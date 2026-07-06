#!/usr/bin/env python3
"""sudo-executor — per-machine root agent for multi-machine sudo-approve.

Runs as root, listens ONLY on 127.0.0.1. The local `sudo-request` client POSTs a
command here; the executor relays it to the hub for passkey approval, then runs
the command locally ONLY if the hub returns an Ed25519-signed directive that
matches exactly (command + this host + single-use nonce + not expired).

No tailnet/public inbound surface: the executor only makes *outbound* calls to
the hub over Tailscale and accepts local requests on loopback.
"""
import fcntl
import hmac
import json
import os
import subprocess
import sys
import time
import tomllib
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CONFIG_PATH = os.environ.get(
    "SUDO_EXECUTOR_CONFIG", "/etc/sudo-executor/config.toml"
)
CMD_TIMEOUT = 120
MAX_OUTPUT = 10240


def load_config():
    with open(CONFIG_PATH, "rb") as f:
        cfg = tomllib.load(f)
    for key in ("hub_url", "host", "executor_token", "hub_pubkey", "local_token"):
        if key not in cfg:
            sys.exit(f"config missing required key: {key}")
    cfg.setdefault("listen_host", "127.0.0.1")
    cfg.setdefault("listen_port", 8090)
    cfg.setdefault("nonce_store", "/var/lib/sudo-executor/used-nonces")
    return cfg


CFG = load_config()
HUB_PUBKEY = Ed25519PublicKey.from_public_bytes(bytes.fromhex(CFG["hub_pubkey"]))


def canonical(directive: dict) -> bytes:
    return json.dumps(directive, sort_keys=True, separators=(",", ":")).encode()


def nonce_seen(nonce: str) -> bool:
    # Check-and-record under an exclusive file lock so two concurrent requests
    # carrying the same directive cannot both pass the replay check.
    path = CFG["nonce_store"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a+") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        f.seek(0)
        if nonce in f.read().split():
            return True
        f.write(nonce + "\n")
        f.flush()
    return False


def hub_post(path: str, payload: dict, timeout: int = 10) -> dict:
    req = urllib.request.Request(
        CFG["hub_url"].rstrip("/") + path,
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {CFG['executor_token']}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def hub_get(path: str, timeout: int = 10) -> dict:
    req = urllib.request.Request(
        CFG["hub_url"].rstrip("/") + path,
        headers={"Authorization": f"Bearer {CFG['executor_token']}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def verify_directive(approval_id: str, command: str, directive: dict, signature_hex: str):
    """Raise on any failure; return None if the directive is valid & authorized."""
    HUB_PUBKEY.verify(bytes.fromhex(signature_hex), canonical(directive))
    if directive.get("approval_id") != approval_id:
        raise ValueError("directive approval_id mismatch")
    if directive.get("host") != CFG["host"]:
        raise ValueError(f"directive host mismatch ({directive.get('host')} != {CFG['host']})")
    if directive.get("command") != command:
        raise ValueError("directive command mismatch (not what we submitted)")
    if float(directive.get("expiry", 0)) < time.time():
        raise ValueError("directive expired")
    nonce = directive.get("nonce")
    if not nonce:
        raise ValueError("directive missing nonce")
    if nonce_seen(nonce):
        raise ValueError("nonce already used (replay)")


def run_command(command: str) -> dict:
    try:
        r = subprocess.run(
            command, shell=True, capture_output=True, timeout=CMD_TIMEOUT, text=True
        )
        return {
            "exit_code": r.returncode,
            "stdout": (r.stdout or "")[:MAX_OUTPUT],
            "stderr": (r.stderr or "")[:MAX_OUTPUT],
        }
    except subprocess.TimeoutExpired:
        return {"exit_code": -1, "stdout": "", "stderr": f"timed out after {CMD_TIMEOUT}s"}
    except Exception as e:  # noqa: BLE001
        return {"exit_code": -1, "stdout": "", "stderr": str(e)}


def handle_request(command: str, reason: str, session_id: str, wait: int) -> dict:
    """Full approve->verify->execute->report loop. Blocks until terminal."""
    created = hub_post(
        "/api/approvals/sudo",
        {"command": command, "reason": reason, "session_id": session_id,
         "target_host": CFG["host"]},
    )
    approval_id = created["id"]
    deadline = time.time() + min(wait, 300)
    while True:
        remaining = max(0, int(deadline - time.time()))
        poll_wait = min(remaining, 25)
        # HTTP read timeout MUST exceed the long-poll wait, else urllib times out mid-poll
        row = hub_get(f"/api/approvals/{approval_id}?wait={poll_wait}", timeout=poll_wait + 15)
        status = row.get("status")
        if status == "approved" and row.get("directive"):
            directive = row["directive"] if isinstance(row["directive"], dict) else json.loads(row["directive"])
            try:
                verify_directive(approval_id, command, directive, row["signature"])
            except (InvalidSignature, ValueError) as e:
                hub_post("/api/executor/result",
                         {"approval_id": approval_id, "exit_code": -1, "stdout": "",
                          "stderr": f"executor rejected directive: {e}"})
                return {"id": approval_id, "status": "rejected", "error": str(e)}
            result = run_command(command)
            hub_post("/api/executor/result", {"approval_id": approval_id, **result})
            return {"id": approval_id, "status": "completed", **result}
        if status in ("denied", "expired", "failed"):
            return {"id": approval_id, "status": status}
        if time.time() >= deadline:
            return {"id": approval_id, "status": status or "pending", "error": "wait timeout"}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path.rstrip("/") != "/run":
            return self._send(404, {"error": "not found"})
        if not hmac.compare_digest(self.headers.get("X-Local-Token") or "", CFG["local_token"]):
            return self._send(401, {"error": "bad local token"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(length) or b"{}")
        except Exception:  # noqa: BLE001
            return self._send(400, {"error": "bad json"})
        command = data.get("command")
        if not command:
            return self._send(400, {"error": "missing command"})
        try:
            result = handle_request(
                command, data.get("reason", ""), data.get("session_id", ""),
                int(data.get("wait", 300)),
            )
            self._send(200, result)
        except Exception as e:  # noqa: BLE001
            self._send(502, {"error": f"hub error: {e}"})

    def log_message(self, *a):  # quiet
        pass


def main():
    srv = ThreadingHTTPServer((CFG["listen_host"], int(CFG["listen_port"])), Handler)
    print(f"sudo-executor host={CFG['host']} listening {CFG['listen_host']}:{CFG['listen_port']} hub={CFG['hub_url']}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
