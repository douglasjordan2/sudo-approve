# sudo-approve — multi-machine architecture

## Problem
The original sudo-approve was a single root daemon that (a) verified a WebAuthn
passkey, (b) sent a push, and (c) executed the approved command locally — all in
one process, exposed to the internet via Tailscale Funnel. Adding a second
machine (the Dell) naively means a second public root executor, and a second
passkey enrollment (passkeys are bound to the origin domain). Bad.

## Insight
Two responsibilities that should be split:
- **Approval brain** (passkey verify, push, UI, audit) → centralize. One hub,
  one passkey, one origin.
- **Executor** (runs the command as root) → must be local to each machine.

## Topology

```
   phone (Tailscale on, passkey)
        │  push (via Pop's existing VAPID gateway — unchanged)
        │  approve over tailnet HTTPS (tailscale serve, NOT Funnel)
        ▼
   ┌──────────────────────────────────────────────┐
   │  HUB  — sudo-approve on home-server           │
   │  • non-root (executes nothing)                │
   │  • WebAuthn (1 passkey, RP = home-server ts.net)│
   │  • Ed25519 signing key                        │
   │  • approvals DB + audit                       │
   └───────────────┬──────────────────────────────┘
       hub-signed directive {id,host,cmd,nonce,exp}
       fetched by executor over TAILSCALE (auth: per-host token)
        ┌──────────┴───────────┬─────────────────────┐
        ▼                      ▼                      ▼
   executor@pop          executor@dell          executor@future
   • root                • root                 • verifies hub Ed25519 sig
   • listens 127.0.0.1   • listens 127.0.0.1    • runs ONLY exact signed cmd
   • NO tailnet/public   • NO tailnet/public    • single-use nonce + expiry
     inbound               inbound
```

## Flow
1. `sudo-request "cmd" "reason"` → local executor on `127.0.0.1` (local token).
2. Executor → hub `POST /api/approvals/sudo {command, reason, target_host}`
   (Bearer per-host executor token), over Tailscale.
3. Hub stores pending, pushes (deep-link → hub approve page on its ts.net host).
4. User opens approve page over tailnet HTTPS, approves with passkey (Face ID).
5. On approval the hub signs `{approval_id, host, command, nonce, issued_at,
   expiry}` with its Ed25519 key and sets status `approved`.
6. Executor (polling) receives the signed directive, verifies:
   hub signature ∧ host==self ∧ command==submitted ∧ nonce unused ∧ not expired,
   then executes as root, captures output.
7. Executor `POST /api/executor/result` → hub sets `completed`; result returns
   to the local client.

## Why it is safe
- **One passkey, one origin** (hub's ts.net host) forever; new machines never
  enroll a passkey — they only register an executor key.
- **No public root executor.** Only the hub's approval UI is reachable, and only
  over the **tailnet** (tailscale serve, not Funnel). Executors have zero
  inbound network surface (localhost only).
- **Signed, command-bound, single-use approvals.** The executor runs only a
  command whose exact text + target host + nonce was Ed25519-signed by the hub
  after a passkey approval. Forgery/replay/substitution are all rejected.
- **Per-machine identity.** Each executor authenticates with its own token;
  Tailscale ACLs can further restrict which devices reach the hub.
- **Hub is non-root.** The internet-adjacent... tailnet-adjacent service no
  longer has root.

## Trust summary
| Threat | Mitigation |
|---|---|
| MITM on tailnet | WireGuard encryption + hub Ed25519 signature on directive |
| Replay of an old approval | single-use nonce + short expiry, checked by executor |
| Compromised/leaked executor token | can only *submit* a request; still needs passkey approval; command runs on that host only |
| Compromised hub host | cannot execute (non-root, no executor there); worst case denies service |
| Stolen phone | passkey requires device unlock (Face ID / user verification) |

## Components
- `app.py` — hub (refactored: + `target_host`, executor endpoints, Ed25519
  signing; − local execution).
- `executor.py` — per-machine root agent (localhost API + hub client + verify + exec).
- `sudo-request` — client, now posts to the local executor.
- `keys/` — hub Ed25519 keypair (hub holds private; executors get public).
- systemd: `sudo-approve.service` (hub, home-server, non-root) ;
  `sudo-executor.service` (each machine, root).

## Config
Hub `.env`: `NOTIFY_URL` (→ Pop gateway over tailscale), `SUDO_API_KEY`,
`WEBAUTHN_RP_ID`/`WEBAUTHN_ORIGIN` (home-server ts.net), `HUB_SIGNING_KEY` (path).
Executor `~/.config/sudo-executor/config.toml`: `hub_url`, `host`,
`executor_token`, `hub_pubkey`, `listen` (127.0.0.1:8090), `local_token`.
