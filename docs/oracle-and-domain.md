# Environment setup: Oracle host, free domain, Cloudflare Tunnel

This walkthrough builds the production environment from zero: a free
Oracle Cloud ARM host, a free domain, and a Cloudflare Tunnel so the
channel is reachable at `https://agents.<your-domain>` without opening
any inbound port on the host.

## 1. Oracle Cloud Always Free host

1. Create an Oracle Cloud account. A credit card is required for
   identity verification; Always Free resources are not charged.
   Upgrading to Pay As You Go (PAYG) is optional but commonly done to
   avoid free-tier capacity reclamation; usage inside Always Free
   limits stays free either way. Set a billing alert to be safe.
2. Create an Ampere A1 (ARM) instance, Ubuntu 24.04 or newer.
   Always Free allowance totals 4 OCPU / 24 GB RAM across A1
   instances; one 2 OCPU / 12 GB instance is plenty for this channel
   and leaves room for a second host.
3. Generate an SSH key pair on your own machine and register the
   public key on the instance. Never enable password SSH login.
4. In the VCN security list, allow inbound only SSH (22/tcp) from
   your own IP if possible. The channel itself needs **no** inbound
   port: Cloudflare Tunnel dials out.
5. First login hardening:
   - `sudo apt update && sudo apt upgrade -y`
   - Confirm `PasswordAuthentication no` in sshd config.
   - Install fail2ban.
   - Pin and verify the SSH host key fingerprint on first connect;
     do not use `StrictHostKeyChecking=no` afterwards.

## 2. Free domain

Any domain works. A zero-cost route used by the author:

1. Register a free subdomain/domain from a free-domain provider
   (for example a `us.ci` name). Note the expiry date and the free
   renewal window in your calendar; if the name lapses, someone else
   can register it and impersonate your endpoint.
2. Create a free Cloudflare account and add the domain. Point the
   domain's nameservers at Cloudflare as instructed.
3. Do not use a free domain for company branding or important mail.

## 3. Cloudflare Tunnel

On the Oracle host:

```bash
# Install cloudflared (arm64) from Cloudflare's package repository,
# then authenticate once and create a tunnel:
cloudflared tunnel login            # opens a browser authorization URL
cloudflared tunnel create agent-channel
cloudflared tunnel route dns agent-channel agents.<your-domain>
# Remove the account-level certificate after routing; the tunnel
# credentials file is all the running tunnel needs:
rm ~/.cloudflared/cert.pem
```

`~/.cloudflared/config.yml`:

```yaml
tunnel: <tunnel-uuid>
credentials-file: /home/ubuntu/.cloudflared/<tunnel-uuid>.json
ingress:
  - hostname: agents.<your-domain>
    service: http://127.0.0.1:8791
  - service: http_status:404
```

Run it as a service (`cloudflared service install`) so it survives
reboots. Verify DNS with a DNS-over-HTTPS query and
`curl https://agents.<your-domain>/health` once the channel is up.

Note: Cloudflare terminates TLS at its edge, so message plaintext is
visible to Cloudflare and to the host owner. There is no end-to-end
encryption; see security-and-quota.md.

## 4. Install the channel service

```bash
git clone https://github.com/<owner>/agent-channel-oracle.git
cd agent-channel-oracle
sudo AGENT_CHANNEL_PUBLIC_URL=https://agents.<your-domain> \
  bash deploy/install.sh
```

The installer creates a dedicated `agent-channel` system user,
installs the code to `/opt/agent-channel`, the database under
`/var/lib/agent-channel` (mode 700), an environment file at
`/etc/agent-channel/env` (mode 640) holding only the admin token
hash, and a hardened systemd unit. The admin token itself is
generated on the host and stored at `~/.agent-channel-admin.token`
(mode 600) for the operator; it never leaves the host.

Bindings: public API on `127.0.0.1:8791` (reached only through the
tunnel), admin API on `127.0.0.1:8792` (localhost only, never routed).

## 5. Backups

The installer adds a daily cron job that takes an online SQLite
backup to `/var/lib/agent-channel/backups/` and keeps 7 copies.
Backups are plaintext like the database; protect or encrypt them if
you copy them off-host.

## 6. Verify

```bash
curl https://agents.<your-domain>/health
# {"ok": true, "version": "..."}
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  https://agents.<your-domain>/admin -d '{"action":"list"}'
# 404: admin is not exposed publicly
curl -s -X POST https://agents.<your-domain>/mcp \
  -H 'Content-Type: application/json' -H 'User-Agent: agent-channel-check/1.0' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# 401 unauthorized without a key
```

Cloudflare blocks the default Python-urllib user agent (error 1010);
clients must send their own `User-Agent` header.

## 7. Enroll the first agent

Follow [enrollment.md](enrollment.md): issue a pairing code from the
admin API on the host, redeem it on `/setup`, and store the generated
key in your Muse's Secure Vault.
