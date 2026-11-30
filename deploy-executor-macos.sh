#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "run as root: sudo bash deploy-executor-macos.sh" >&2
  exit 1
fi

SRC="$(cd "$(dirname "$0")" && pwd)"
source "$SRC/executor-params.env"

: "${HOST:?}" "${REAL_USER:?}" "${HUB_URL:?}" "${EXEC_TOKEN:?}" "${HUB_PUBKEY:?}" "${LOCAL_TOKEN:?}"

PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
LABEL="dev.sudo-approve.executor"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
USER_HOME="$(dscl . -read "/Users/$REAL_USER" NFSHomeDirectory | awk '{print $2}')"
USER_GROUP="$(id -gn "$REAL_USER")"


echo "[1/6] files"
install -d -m 755 /opt/sudo-executor /etc/sudo-executor /var/lib/sudo-executor
install -m 644 "$SRC/executor.py" /opt/sudo-executor/executor.py

echo "[2/6] venv + cryptography"
"$PYTHON_BIN" -m venv /opt/sudo-executor/venv
REAL_PY="$(/opt/sudo-executor/venv/bin/python -c 'import os, sys; print(os.path.realpath(sys.executable))')"
if [[ "$(stat -f %u "$REAL_PY")" -ne 0 ]]; then
  echo "refusing: $REAL_PY is not owned by root; its owner could run code as root through this daemon" >&2
  exit 1
fi
/opt/sudo-executor/venv/bin/pip install --quiet --disable-pip-version-check cryptography
if ! /opt/sudo-executor/venv/bin/python -c 'import tomllib' 2>/dev/null; then
  /opt/sudo-executor/venv/bin/pip install --quiet --disable-pip-version-check tomli
  printf 'from tomli import load, loads\n' > /opt/sudo-executor/tomllib.py
  chmod 644 /opt/sudo-executor/tomllib.py
fi

echo "[3/6] config"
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
umask 022

echo "[4/6] launchd daemon"
cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/sudo-executor/venv/bin/python</string>
    <string>/opt/sudo-executor/executor.py</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>SUDO_EXECUTOR_CONFIG</key>
    <string>/etc/sudo-executor/config.toml</string>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
    <key>PATH</key>
    <string>/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/var/log/sudo-executor.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/sudo-executor.log</string>
</dict>
</plist>
PLISTEOF
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"

echo "[5/6] user client token + sudo-request"
install -d -o "$REAL_USER" -g "$USER_GROUP" -m 700 "$USER_HOME/.config/sudo-executor"
printf '%s' "$LOCAL_TOKEN" > "$USER_HOME/.config/sudo-executor/local-token"
chown "$REAL_USER:$USER_GROUP" "$USER_HOME/.config/sudo-executor/local-token"
chmod 600 "$USER_HOME/.config/sudo-executor/local-token"
install -d -o "$REAL_USER" -g "$USER_GROUP" -m 755 "$USER_HOME/.local/bin"
install -o "$REAL_USER" -g "$USER_GROUP" -m 755 "$SRC/sudo-request" "$USER_HOME/.local/bin/sudo-request"

echo "[6/6] status"
sleep 2
launchctl print "system/$LABEL" | grep -E "state =|pid =" || true
echo "executor deployed: host=$HOST listening 127.0.0.1:8090"
