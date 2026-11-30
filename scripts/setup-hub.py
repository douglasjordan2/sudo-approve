#!/usr/bin/env python3
"""One-shot hub setup wizard.

Generates everything the hub needs and prints everything each executor needs:

  1. Detects your tailnet hostname (via `tailscale status --json`)
  2. Writes .env with fresh SUDO_API_KEY / SUDO_APPROVE_SECRET
  3. Generates the Ed25519 hub signing keypair (keys/hub-ed25519[.pub])
  4. Generates a VAPID keypair (keys/vapid-private.pem) for built-in web push
  5. Prints a ready-to-paste executor-params.env for your executor machines
  6. Prints a QR code for the phone registration page

Idempotent: existing .env and keys are kept; only missing pieces are created.

Usage:
    ./venv/bin/python scripts/setup-hub.py
"""
import json
import os
import secrets
import stat
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV_PATH = os.path.join(BASE, ".env")
KEYS_DIR = os.path.join(BASE, "keys")
HUB_KEY_PATH = os.path.join(KEYS_DIR, "hub-ed25519")
VAPID_KEY_PATH = os.path.join(KEYS_DIR, "vapid-private.pem")


def say(msg):
    print(msg)


TAILSCALE_BINS = (
    "tailscale",
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
)


def detect_tailnet_host():
    for binary in TAILSCALE_BINS:
        try:
            out = subprocess.run(
                [binary, "status", "--json"],
                capture_output=True, text=True, timeout=5,
            )
            if out.returncode == 0:
                dns = json.loads(out.stdout).get("Self", {}).get("DNSName", "")
                if dns:
                    return dns.rstrip(".")
        except Exception:
            pass
    return ""


def parse_env(path):
    values = {}
    if not os.path.exists(path):
        return values
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip()
    return values


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def ensure_env(host):
    existing = parse_env(ENV_PATH)
    if existing:
        say(f"[1/5] .env already exists — keeping it ({ENV_PATH})")
        return existing

    api_key = secrets.token_hex(32)
    hmac_secret = secrets.token_hex(32)
    origin = f"https://{host}"
    content = f"""WEBAUTHN_RP_ID={host}
WEBAUTHN_ORIGIN={origin}
BASE_URL={origin}
SUDO_API_KEY={api_key}
SUDO_APPROVE_SECRET={hmac_secret}
HUB_SIGNING_KEY_PATH=keys/hub-ed25519
VAPID_SUBJECT=mailto:admin@{host}
# Optional: forward pushes to an external gateway as well (see README)
# NOTIFY_URL=
"""
    write_private(ENV_PATH, content)
    say(f"[1/5] wrote .env with fresh secrets ({ENV_PATH}, mode 600)")
    return parse_env(ENV_PATH)


def ensure_hub_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    os.makedirs(KEYS_DIR, exist_ok=True)
    pub_path = HUB_KEY_PATH + ".pub"
    if os.path.exists(HUB_KEY_PATH):
        say(f"[2/5] hub signing key already exists — keeping it ({HUB_KEY_PATH})")
        with open(pub_path) as f:
            return f.read().strip()

    key = Ed25519PrivateKey.generate()
    write_private(HUB_KEY_PATH, key.private_bytes_raw().hex() + "\n")
    pub_hex = key.public_key().public_bytes_raw().hex()
    with open(pub_path, "w") as f:
        f.write(pub_hex + "\n")
    say(f"[2/5] generated hub Ed25519 signing keypair ({HUB_KEY_PATH})")
    return pub_hex


def ensure_vapid_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    if os.path.exists(VAPID_KEY_PATH):
        say(f"[3/5] VAPID key already exists — keeping it ({VAPID_KEY_PATH})")
        return

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    write_private(VAPID_KEY_PATH, pem.decode())
    say(f"[3/5] generated VAPID keypair for web push ({VAPID_KEY_PATH})")


def print_executor_params(host, env, pub_hex):
    local_token = secrets.token_hex(32)
    say("\n[4/5] executor config — copy this into executor-params.env on each")
    say("      machine that needs root, then run: sudo bash deploy-executor.sh\n")
    say("      ─" * 8)
    say(f"""HOST=<short-name-for-that-machine>
REAL_USER={os.environ.get('SUDO_USER') or os.environ.get('USER', 'youruser')}
HUB_URL=https://{host}
EXEC_TOKEN={env.get('SUDO_API_KEY', '<SUDO_API_KEY from .env>')}
HUB_PUBKEY={pub_hex}
LOCAL_TOKEN={local_token}""")
    say("      ─" * 8)
    say("      (generate a different LOCAL_TOKEN per machine: "
        "python3 -c \"import secrets; print(secrets.token_hex(32))\")")


def print_qr(host):
    url = f"https://{host}/register"
    say(f"\n[5/5] register your phone: {url}\n")
    try:
        import segno
        segno.make(url).terminal(compact=True)
    except ImportError:
        say("      (pip install segno to get a scannable QR code here)")
    except Exception:
        say("      (QR render failed — open the URL manually)")


def main():
    say("sudo-approve hub setup\n" + "=" * 22)

    host = detect_tailnet_host()
    if host:
        say(f"detected tailnet hostname: {host}")
    else:
        say("could not detect a tailnet hostname (is tailscale up?)")
        host = input("enter the hub's tailnet DNS name (e.g. myhub.tail1234.ts.net): ").strip()
        if not host:
            sys.exit("a hostname is required — WebAuthn passkeys are bound to it")

    env = ensure_env(host)
    pub_hex = ensure_hub_key()
    ensure_vapid_key()
    print_executor_params(env.get("WEBAUTHN_RP_ID", host), env, pub_hex)
    print_qr(env.get("WEBAUTHN_RP_ID", host))

    say("""
next steps
──────────
  1. start the hub:      ./venv/bin/python app.py
     (or install the systemd unit — see sudo-approve.service.example)
  2. expose it tailnet-only over HTTPS:  sudo tailscale serve --bg 8080
  3. scan the QR code on your phone → register passkey → enable notifications
     (iPhone: Share → Add to Home Screen first, then open the installed app)
  4. set up each executor with the block above, then:
     sudo-request "whoami" "first test"
""")


if __name__ == "__main__":
    main()
