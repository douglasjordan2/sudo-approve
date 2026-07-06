import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request as flask_request
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

try:
    from pywebpush import webpush, WebPushException
except ImportError:
    webpush = None

load_dotenv()

app = Flask(__name__)

DB_PATH = os.environ.get("SUDO_APPROVE_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sudo-approve.db"))
NOTIFY_URL = os.environ.get("NOTIFY_URL", "")
BASE_URL = os.environ.get("BASE_URL", "").rstrip("/")
RP_ID = os.environ.get("WEBAUTHN_RP_ID", "localhost")
RP_NAME = "Sudo Approve"
ORIGIN = os.environ.get("WEBAUTHN_ORIGIN", "https://localhost").split(",")
# Auth secrets are mandatory. An empty SUDO_API_KEY would make require_api_key()
# a no-op (every "protected" endpoint open to any tailnet peer), and a random
# per-process HMAC secret silently invalidates in-flight tokens on restart.
# Fail closed unless explicitly running in local-dev insecure mode.
INSECURE = os.environ.get("SUDO_APPROVE_INSECURE") == "1"
API_KEY = os.environ.get("SUDO_API_KEY", "")
HMAC_SECRET = os.environ.get("SUDO_APPROVE_SECRET", "")
if not INSECURE:
    _missing = [n for n, v in (("SUDO_API_KEY", API_KEY),
                               ("SUDO_APPROVE_SECRET", HMAC_SECRET)) if not v]
    if _missing:
        raise SystemExit(
            "sudo-approve: refusing to start without " + ", ".join(_missing) +
            '. Generate with: python3 -c "import secrets; print(secrets.token_hex(32))". '
            "Set SUDO_APPROVE_INSECURE=1 only for local development."
        )
elif not HMAC_SECRET:
    HMAC_SECRET = secrets.token_hex(32)
EXPIRY_SECONDS = 300

# Ed25519 hub signing key. Executors hold the matching public key and run a
# command only if its directive was signed here after a passkey approval.
HUB_SIGNING_KEY_PATH = os.environ.get(
    "HUB_SIGNING_KEY_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys", "hub-ed25519"),
)


def load_signing_key():
    with open(HUB_SIGNING_KEY_PATH, "rb") as f:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().decode().strip()))


HUB_SIGNING_KEY = load_signing_key()

# Built-in web push: enabled iff a VAPID private key exists (the setup wizard
# generates one). NOTIFY_URL remains as an escape hatch for external gateways.
VAPID_PRIVATE_KEY_PATH = os.environ.get(
    "VAPID_PRIVATE_KEY_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys", "vapid-private.pem"),
)
VAPID_SUBJECT = os.environ.get("VAPID_SUBJECT", "mailto:admin@example.com")


def load_vapid_public_key():
    if webpush is None or not os.path.exists(VAPID_PRIVATE_KEY_PATH):
        return None
    with open(VAPID_PRIVATE_KEY_PATH, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    raw = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


VAPID_PUBLIC_KEY = load_vapid_public_key()


def canonical(directive):
    return json.dumps(directive, sort_keys=True, separators=(",", ":")).encode()


def sign_directive(approval_id, host, command):
    directive = {
        "approval_id": approval_id,
        "host": host,
        "command": command,
        "nonce": uuid.uuid4().hex,
        "issued_at": time.time(),
        "expiry": time.time() + EXPIRY_SECONDS,
    }
    signature = HUB_SIGNING_KEY.sign(canonical(directive)).hex()
    return directive, signature


def require_api_key():
    if not API_KEY:
        return None
    auth = flask_request.headers.get("Authorization", "")
    if auth == f"Bearer {API_KEY}":
        return None
    return jsonify({"error": "Unauthorized"}), 401
CMD_TIMEOUT = 120
MAX_OUTPUT = 10240


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY,
            session_id TEXT,
            command TEXT NOT NULL,
            reason TEXT,
            target_host TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            decided_at TEXT,
            completed_at TEXT,
            exit_code INTEGER,
            stdout TEXT,
            stderr TEXT,
            directive TEXT,
            signature TEXT
        );
        CREATE TABLE IF NOT EXISTS webauthn_credentials (
            id TEXT PRIMARY KEY,
            public_key BLOB NOT NULL,
            sign_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS webauthn_challenges (
            challenge TEXT PRIMARY KEY,
            approval_id TEXT,
            type TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS push_subscriptions (
            endpoint TEXT PRIMARY KEY,
            subscription TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    """)
    # migrate older DBs that predate the multi-machine columns
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(approvals)").fetchall()}
    for col in ("target_host", "directive", "signature"):
        if col not in cols:
            conn.execute(f"ALTER TABLE approvals ADD COLUMN {col} TEXT")
    conn.commit()
    conn.close()


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def cmd_hash(command):
    return hashlib.sha256((command or "").encode()).hexdigest()


def make_auth_token(approval_id, command_hash):
    # Bound to the command hash so the token only authorizes signing the exact
    # command the passkey approved — not whatever later sits in the DB row.
    ts = str(int(time.time()))
    sig = hmac.new(
        HMAC_SECRET.encode(), f"{approval_id}:{command_hash}:{ts}".encode(), hashlib.sha256
    ).hexdigest()
    return f"{ts}:{sig}"


def verify_auth_token(approval_id, token, command_hash):
    try:
        ts, sig = token.split(":", 1)
        if abs(time.time() - int(ts)) > 60:
            return False
        expected = hmac.new(
            HMAC_SECRET.encode(), f"{approval_id}:{command_hash}:{ts}".encode(), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def make_deny_token(approval_id):
    ts = str(int(time.time()))
    sig = hmac.new(
        HMAC_SECRET.encode(), f"deny:{approval_id}:{ts}".encode(), hashlib.sha256
    ).hexdigest()
    return f"{ts}:{sig}"


def verify_deny_token(approval_id, token):
    try:
        ts, sig = token.split(":", 1)
        if abs(time.time() - int(ts)) > EXPIRY_SECONDS:
            return False
        expected = hmac.new(
            HMAC_SECRET.encode(), f"deny:{approval_id}:{ts}".encode(), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def send_push(approval_id, command, reason, target_host=None):
    host = f"[{target_host}] " if target_host else ""
    payload = {
        "title": f"{host}Sudo Approval Required",
        "body": f"{command}\n{reason or ''}".strip(),
        "url": f"{BASE_URL}/approve/{approval_id}",
        "tag": f"sudo-{approval_id}",
        "source": "sudo-approve",
        "requireInteraction": True,
        "actions": [
            {"action": "approve", "title": "Review"}
        ],
    }
    send_webpush(payload)
    if NOTIFY_URL:
        try:
            requests.post(NOTIFY_URL, json=payload, timeout=5)
        except Exception:
            pass


def send_webpush(payload):
    if not VAPID_PUBLIC_KEY:
        return
    conn = get_db()
    subs = conn.execute("SELECT endpoint, subscription FROM push_subscriptions").fetchall()
    conn.close()
    dead = []
    for row in subs:
        try:
            webpush(
                subscription_info=json.loads(row["subscription"]),
                data=json.dumps(payload),
                vapid_private_key=VAPID_PRIVATE_KEY_PATH,
                vapid_claims={"sub": VAPID_SUBJECT},
            )
        except WebPushException as e:
            if e.response is not None and e.response.status_code in (404, 410):
                dead.append(row["endpoint"])
        except Exception:
            pass
    if dead:
        conn = get_db()
        conn.executemany(
            "DELETE FROM push_subscriptions WHERE endpoint=?", [(d,) for d in dead]
        )
        conn.commit()
        conn.close()


# NOTE: the hub deliberately has no command-execution path. Approved commands
# are executed only by the per-machine sudo-executor (root, localhost-only),
# which verifies the Ed25519-signed directive first. See DESIGN.md.


def expiry_loop():
    while True:
        time.sleep(30)
        try:
            conn = get_db()
            cutoff = datetime.now(timezone.utc).timestamp() - EXPIRY_SECONDS
            rows = conn.execute(
                "SELECT id, created_at FROM approvals WHERE status='pending'"
            ).fetchall()
            for row in rows:
                created = datetime.fromisoformat(row["created_at"]).timestamp()
                if created < cutoff:
                    conn.execute(
                        "UPDATE approvals SET status='expired', decided_at=? WHERE id=?",
                        (now_iso(), row["id"]),
                    )
            conn.commit()
            conn.execute(
                "DELETE FROM webauthn_challenges WHERE created_at < datetime('now', '-5 minutes')"
            )
            conn.commit()
            conn.close()
        except Exception:
            pass


@app.route("/api/approvals/sudo", methods=["POST"])
def create_approval():
    err = require_api_key()
    if err:
        return err
    data = flask_request.json
    if not data or "command" not in data:
        return jsonify({"error": "Missing command"}), 400
    if not data.get("target_host"):
        return jsonify({"error": "Missing target_host"}), 400

    approval_id = str(uuid.uuid4())
    conn = get_db()
    conn.execute(
        "INSERT INTO approvals (id, session_id, command, reason, target_host, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
        (approval_id, data.get("session_id"), data["command"], data.get("reason"),
         data.get("target_host"), now_iso()),
    )
    conn.commit()
    conn.close()

    threading.Thread(
        target=send_push,
        args=(approval_id, data["command"], data.get("reason"), data.get("target_host")),
        daemon=True,
    ).start()

    return jsonify({"id": approval_id, "status": "pending"})


@app.route("/api/approvals/<approval_id>", methods=["GET"])
def get_approval(approval_id):
    err = require_api_key()
    if err:
        return err
    wait = flask_request.args.get("wait", type=int, default=0)
    wait = min(wait, EXPIRY_SECONDS)
    deadline = time.time() + wait
    while True:
        conn = get_db()
        row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Not found"}), 404
        if row["status"] != "pending" or time.time() >= deadline:
            out = dict(row)
            if out.get("directive"):
                try:
                    out["directive"] = json.loads(out["directive"])
                except (TypeError, ValueError):
                    pass
            return jsonify(out)
        time.sleep(1)


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "sudo-approve", "webpush": bool(VAPID_PUBLIC_KEY)})


@app.route("/api/push/vapid-public-key", methods=["GET"])
def vapid_public_key():
    if not VAPID_PUBLIC_KEY:
        return jsonify({"error": "Web push not configured"}), 404
    return jsonify({"key": VAPID_PUBLIC_KEY})


@app.route("/api/push/subscribe", methods=["POST"])
def push_subscribe():
    sub = flask_request.json
    if not sub or "endpoint" not in sub or "keys" not in sub:
        return jsonify({"error": "Invalid subscription"}), 400
    conn = get_db()
    conn.execute(
        "INSERT INTO push_subscriptions (endpoint, subscription, created_at) VALUES (?, ?, ?) "
        "ON CONFLICT(endpoint) DO UPDATE SET subscription=excluded.subscription",
        (sub["endpoint"], json.dumps(sub), now_iso()),
    )
    conn.commit()
    conn.close()
    return jsonify({"subscribed": True})


@app.route("/api/push/test", methods=["POST"])
def push_test():
    if not VAPID_PUBLIC_KEY:
        return jsonify({"error": "Web push not configured"}), 404
    send_webpush({
        "title": "Sudo Approve test",
        "body": "Push notifications are working.",
        "url": f"{BASE_URL}/",
        "tag": "sudo-test",
    })
    return jsonify({"sent": True})


SW_JS = """\
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('push', (e) => {
  let d = {};
  try { d = e.data.json(); } catch (err) {}
  e.waitUntil(self.registration.showNotification(d.title || 'Sudo Approve', {
    body: d.body || '',
    tag: d.tag,
    requireInteraction: !!d.requireInteraction,
    icon: '/icon.svg',
    data: { url: d.url },
  }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil(self.clients.openWindow(url));
});
"""

ICON_SVG = """\
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">
  <rect width="100" height="100" rx="22" fill="#0c0c0c"/>
  <text x="50" y="66" font-size="48" text-anchor="middle">&#128274;</text>
</svg>
"""


@app.route("/sw.js")
def service_worker():
    return app.response_class(SW_JS, mimetype="application/javascript")


@app.route("/icon.svg")
def icon_svg():
    return app.response_class(ICON_SVG, mimetype="image/svg+xml")


@app.route("/manifest.json")
def manifest():
    return jsonify({
        "name": "Sudo Approve",
        "short_name": "Sudo",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0c0c0c",
        "theme_color": "#0c0c0c",
        "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"}],
    })


@app.route("/api/webauthn/register/options", methods=["GET"])
def register_options():
    conn = get_db()
    existing = conn.execute("SELECT id FROM webauthn_credentials").fetchall()
    conn.close()

    exclude = [
        PublicKeyCredentialDescriptor(id=bytes.fromhex(row["id"]))
        for row in existing
    ]

    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_name="admin",
        user_id=b"sudo-approve-admin",
        user_display_name="Admin",
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=exclude if exclude else None,
    )

    conn = get_db()
    conn.execute(
        "INSERT INTO webauthn_challenges (challenge, type, created_at) VALUES (?, 'registration', ?)",
        (options.challenge.hex(), now_iso()),
    )
    conn.commit()
    conn.close()

    return options_to_json(options), 200, {"Content-Type": "application/json"}


@app.route("/api/webauthn/register/verify", methods=["POST"])
def register_verify():
    body = flask_request.get_data(as_text=True)

    conn = get_db()
    challenge_row = conn.execute(
        "SELECT challenge FROM webauthn_challenges WHERE type='registration' ORDER BY created_at DESC LIMIT 1"
    ).fetchone()

    if not challenge_row:
        conn.close()
        return jsonify({"error": "No pending challenge"}), 400

    challenge_hex = challenge_row["challenge"]
    conn.execute("DELETE FROM webauthn_challenges WHERE challenge=?", (challenge_hex,))
    conn.commit()

    try:
        verification = verify_registration_response(
            credential=body,
            expected_challenge=bytes.fromhex(challenge_hex),
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            require_user_verification=True,
        )
    except Exception as e:
        conn.close()
        return jsonify({"error": str(e)}), 400

    conn.execute(
        "INSERT INTO webauthn_credentials (id, public_key, sign_count, created_at) VALUES (?, ?, ?, ?)",
        (
            verification.credential_id.hex(),
            verification.credential_public_key,
            verification.sign_count,
            now_iso(),
        ),
    )
    conn.commit()
    conn.close()

    return jsonify({"verified": True})


@app.route("/api/webauthn/auth/options/<approval_id>", methods=["GET"])
def auth_options(approval_id):
    conn = get_db()
    approval = conn.execute("SELECT status FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not approval:
        conn.close()
        return jsonify({"error": "Approval not found"}), 404
    if approval["status"] != "pending":
        conn.close()
        return jsonify({"error": f"Approval already {approval['status']}"}), 400

    creds = conn.execute("SELECT id FROM webauthn_credentials").fetchall()
    if not creds:
        conn.close()
        return jsonify({"error": "No passkey registered"}), 400

    allow = [
        PublicKeyCredentialDescriptor(id=bytes.fromhex(row["id"]))
        for row in creds
    ]

    options = generate_authentication_options(
        rp_id=RP_ID,
        allow_credentials=allow,
        user_verification=UserVerificationRequirement.REQUIRED,
    )

    conn.execute(
        "INSERT INTO webauthn_challenges (challenge, approval_id, type, created_at) VALUES (?, ?, 'authentication', ?)",
        (options.challenge.hex(), approval_id, now_iso()),
    )
    conn.commit()
    conn.close()

    return options_to_json(options), 200, {"Content-Type": "application/json"}


@app.route("/api/webauthn/auth/verify", methods=["POST"])
def auth_verify():
    body = flask_request.get_data(as_text=True)
    data = json.loads(body)
    approval_id = data.get("approval_id")
    if not approval_id:
        return jsonify({"error": "Missing approval_id"}), 400

    conn = get_db()
    challenge_row = conn.execute(
        "SELECT challenge FROM webauthn_challenges WHERE approval_id=? AND type='authentication' ORDER BY created_at DESC LIMIT 1",
        (approval_id,),
    ).fetchone()

    if not challenge_row:
        conn.close()
        return jsonify({"error": "No pending challenge"}), 400

    challenge_hex = challenge_row["challenge"]
    conn.execute("DELETE FROM webauthn_challenges WHERE challenge=?", (challenge_hex,))
    conn.commit()

    cred_id_hex = data.get("id", "")
    cred_row = None
    creds = conn.execute("SELECT * FROM webauthn_credentials").fetchall()
    for c in creds:
        if c["id"] == cred_id_hex:
            cred_row = c
            break

    if not cred_row:
        for c in creds:
            try:
                verification = verify_authentication_response(
                    credential=body,
                    expected_challenge=bytes.fromhex(challenge_hex),
                    expected_rp_id=RP_ID,
                    expected_origin=ORIGIN,
                    credential_public_key=c["public_key"],
                    credential_current_sign_count=c["sign_count"],
                    require_user_verification=True,
                )
                cred_row = c
                break
            except Exception:
                continue

    if not cred_row:
        conn.close()
        return jsonify({"error": "Unknown credential"}), 400

    try:
        verification = verify_authentication_response(
            credential=body,
            expected_challenge=bytes.fromhex(challenge_hex),
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            credential_public_key=cred_row["public_key"],
            credential_current_sign_count=cred_row["sign_count"],
            require_user_verification=True,
        )
    except Exception as e:
        conn.close()
        return jsonify({"error": str(e)}), 400

    conn.execute(
        "UPDATE webauthn_credentials SET sign_count=? WHERE id=?",
        (verification.new_sign_count, cred_row["id"]),
    )
    approval = conn.execute(
        "SELECT command FROM approvals WHERE id=?", (approval_id,)
    ).fetchone()
    conn.commit()
    conn.close()

    if not approval:
        return jsonify({"error": "Approval not found"}), 404

    token = make_auth_token(approval_id, cmd_hash(approval["command"]))
    return jsonify({"verified": True, "token": token})


@app.route("/api/approvals/<approval_id>/decide", methods=["POST"])
def decide_approval(approval_id):
    data = flask_request.json
    if not data or "decision" not in data:
        return jsonify({"error": "Missing decision"}), 400

    decision = data["decision"]
    if decision not in ("approved", "denied"):
        return jsonify({"error": "Invalid decision"}), 400

    conn = get_db()
    row = conn.execute(
        "SELECT command, target_host, status FROM approvals WHERE id=?", (approval_id,)
    ).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Not found"}), 404
    if row["status"] != "pending":
        conn.close()
        return jsonify({"error": f"Already {row['status']}"}), 400

    if decision == "approved":
        token = data.get("token")
        if not token or not verify_auth_token(approval_id, token, cmd_hash(row["command"])):
            conn.close()
            return jsonify({"error": "Invalid or expired auth token"}), 403
    else:  # denied
        deny_token = data.get("deny_token")
        if not (deny_token and verify_deny_token(approval_id, deny_token)):
            err = require_api_key()
            if err:
                conn.close()
                return err

    if decision == "approved":
        directive, signature = sign_directive(
            approval_id, row["target_host"], row["command"]
        )
        cur = conn.execute(
            "UPDATE approvals SET status='approved', decided_at=?, directive=?, signature=? WHERE id=? AND status='pending'",
            (now_iso(), json.dumps(directive), signature, approval_id),
        )
    else:
        cur = conn.execute(
            "UPDATE approvals SET status=?, decided_at=? WHERE id=? AND status='pending'",
            (decision, now_iso(), approval_id),
        )
    conn.commit()
    changed = cur.rowcount
    conn.close()
    # Conditional update closes the check-then-act race: if a concurrent
    # decision already landed, no row changed and we reject.
    if changed != 1:
        return jsonify({"error": "Already decided"}), 409

    return jsonify({"status": decision})


@app.route("/api/executor/result", methods=["POST"])
def executor_result():
    err = require_api_key()
    if err:
        return err
    data = flask_request.json or {}
    approval_id = data.get("approval_id")
    if not approval_id:
        return jsonify({"error": "Missing approval_id"}), 400
    conn = get_db()
    row = conn.execute("SELECT status FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Not found"}), 404
    if row["status"] != "approved":
        conn.close()
        return jsonify({"error": f"Not awaiting result (status={row['status']})"}), 409
    final = "completed" if data.get("exit_code", -1) == 0 else "failed"
    conn.execute(
        "UPDATE approvals SET status=?, completed_at=?, exit_code=?, stdout=?, stderr=? WHERE id=?",
        (final, now_iso(), data.get("exit_code"),
         (data.get("stdout") or "")[:MAX_OUTPUT], (data.get("stderr") or "")[:MAX_OUTPUT],
         approval_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"status": final})


@app.route("/")
def dashboard():
    conn = get_db()
    # Only the columns the index renders — keep command output off the list view.
    approvals = conn.execute(
        "SELECT id, command, status, created_at FROM approvals ORDER BY created_at DESC LIMIT 20"
    ).fetchall()
    conn.close()
    items = [dict(r) for r in approvals]
    return render_template("dashboard.html", approvals=items)


@app.route("/register")
def register_page():
    return render_template("register.html", push_enabled=bool(VAPID_PUBLIC_KEY))


@app.route("/approve/<approval_id>")
def approve_page(approval_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    conn.close()
    if not row:
        return "Not found", 404
    deny_token = make_deny_token(approval_id) if row["status"] == "pending" else ""
    return render_template("approve.html", approval=dict(row), deny_token=deny_token)


if __name__ == "__main__":
    init_db()
    threading.Thread(target=expiry_loop, daemon=True).start()
    app.run(host="127.0.0.1", port=8080, debug=False, threaded=True)
