#!/usr/bin/env bash
# Install Agent Channel as a hardened systemd service.
# Usage: sudo AGENT_CHANNEL_PUBLIC_URL=https://agents.example.com bash deploy/install.sh
set -euo pipefail

PUBLIC_URL="${AGENT_CHANNEL_PUBLIC_URL:?set AGENT_CHANNEL_PUBLIC_URL}"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OPERATOR_HOME="$(getent passwd "${SUDO_USER:-$USER}" | cut -d: -f6)"

id agent-channel >/dev/null 2>&1 || \
  useradd --system --home-dir /var/lib/agent-channel --shell /usr/sbin/nologin agent-channel

install -d -o root -g root -m 755 /opt/agent-channel
install -o root -g root -m 644 "$SRC_DIR/server.py" "$SRC_DIR/channel_oauth.py" /opt/agent-channel/
install -o root -g root -m 755 "$SRC_DIR/deploy/backup.py" /opt/agent-channel/backup.py
install -d -o agent-channel -g agent-channel -m 700 /var/lib/agent-channel
install -d -o root -g agent-channel -m 750 /etc/agent-channel

TOKEN_FILE="$OPERATOR_HOME/.agent-channel-admin.token"
if [[ ! -f "$TOKEN_FILE" ]]; then
  umask 077
  python3 -c 'import secrets; print(secrets.token_urlsafe(40))' > "$TOKEN_FILE"
  chown "${SUDO_USER:-$USER}" "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  echo "admin token generated at $TOKEN_FILE (keep it on this host only)"
fi
ADMIN_HASH="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1]).read().strip().encode()).hexdigest())' "$TOKEN_FILE")"

cat > /etc/agent-channel/env <<ENV
AGENT_CHANNEL_DB=/var/lib/agent-channel/agent-channel.db
AGENT_CHANNEL_PUBLIC_URL=$PUBLIC_URL
AGENT_CHANNEL_ADMIN_HASH=$ADMIN_HASH
ENV
chown root:agent-channel /etc/agent-channel/env
chmod 640 /etc/agent-channel/env

install -o root -g root -m 644 "$SRC_DIR/deploy/agent-channel.service" \
  /etc/systemd/system/agent-channel.service
cat > /etc/cron.d/agent-channel-backup <<'CRON'
40 3 * * * agent-channel /usr/bin/python3 /opt/agent-channel/backup.py
CRON

systemctl daemon-reload
systemctl enable --now agent-channel.service
sleep 2
systemctl is-active agent-channel.service
curl -s http://127.0.0.1:8791/health
echo
echo "installed. Public URL: $PUBLIC_URL (route it via Cloudflare Tunnel to 127.0.0.1:8791)"
