#!/usr/bin/env bash
# Deploy the sudo-executor on this machine. Run as root:  sudo bash deploy-executor.sh
# Reads executor-params.env (HOST, REAL_USER, HUB_URL, EXEC_TOKEN, HUB_PUBKEY, LOCAL_TOKEN) beside it.
set -e
SRC="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
source "$SRC/executor-params.env"
echo "[1/6] python3-cryptography"; apt-get install -y python3-cryptography >/dev/null 2>&1 || true
echo "[2/6] files"; install -d -m 755 /opt/sudo-executor /etc/sudo-executor /var/lib/sudo-executor
install -m 644 "$SRC/executor.py" /opt/sudo-executor/executor.py
umask 077
cat > /etc/sudo-executor/config.toml <<TOML
hub_url = "$HUB_URL"
host = "$HOST"
executor_token = "$EXEC_TOKEN"
hub_pubkey = "$HUB_PUBKEY"
local_token = "$LOCAL_TOKEN"
listen_host = "127.0.0.1"
listen_port = 8090
nonce_store = "/var/lib/sudo-executor/used-nonces"
TOML
chmod 600 /etc/sudo-executor/config.toml
echo "[3/6] systemd unit"
cat > /etc/systemd/system/sudo-executor.service <<UNIT
[Unit]
Description=sudo-executor (root, localhost-only; runs hub-approved commands)
After=network-online.target
[Service]
Environment=SUDO_EXECUTOR_CONFIG=/etc/sudo-executor/config.toml
ExecStart=/usr/bin/python3 /opt/sudo-executor/executor.py
Restart=on-failure
User=root
[Install]
WantedBy=multi-user.target
UNIT
echo "[4/6] enable + start"; systemctl daemon-reload; systemctl enable --now sudo-executor.service
echo "[5/6] user client token + sudo-request"
install -d -o "$REAL_USER" -g "$REAL_USER" -m 700 "/home/$REAL_USER/.config/sudo-executor"
printf '%s' "$LOCAL_TOKEN" > "/home/$REAL_USER/.config/sudo-executor/local-token"
chown "$REAL_USER:$REAL_USER" "/home/$REAL_USER/.config/sudo-executor/local-token"; chmod 600 "/home/$REAL_USER/.config/sudo-executor/local-token"
install -d -o "$REAL_USER" -g "$REAL_USER" -m 755 "/home/$REAL_USER/.local/bin"
install -o "$REAL_USER" -g "$REAL_USER" -m 755 "$SRC/sudo-request" "/home/$REAL_USER/.local/bin/sudo-request"
echo "[6/6] status"; sleep 1; systemctl is-active sudo-executor.service
echo "executor deployed: host=$HOST listening 127.0.0.1:8090"
