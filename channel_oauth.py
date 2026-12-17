"""OAuth 2.0 enrollment for Agent Channel (authorization code + PKCE + DCR).

Why this exists: each Muse owner must obtain a credential without any token
passing through chat or files. The owner opens the authorize page on this
server, chooses an agent id and sets (or re-enters) that agent's passphrase
over HTTPS; the server stores only its SHA-256 hash and issues OAuth tokens
to the owner's Muse connector, which keeps them in Secure Vault.

Passphrases of OAuth-created agents are NOT accepted as raw bearer tokens
(agents.allow_bearer=0); only short-lived access tokens work on /mcp.
"""
import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
import urllib.parse

ALLOWED_REDIRECTS = {
    "https://agent.meta.ai/api/hatch/oauth/callback",
    "https://claude.ai/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
}
AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
CODE_TTL = 300
ACCESS_TTL = 3600
REFRESH_TTL = 90 * 86400
PENDING_TTL = 600
MAX_FAILS = 10
FAIL_WINDOW = 900

SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_clients(
  client_id TEXT PRIMARY KEY, secret_hash TEXT, redirect_uris TEXT NOT NULL,
  created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_pending(
  nonce TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL, state TEXT, resource TEXT, scope TEXT,
  expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_codes(
  code_hash TEXT PRIMARY KEY, agent TEXT NOT NULL, client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, resource TEXT,
  expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS oauth_tokens(
  token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, agent TEXT NOT NULL,
  client_id TEXT NOT NULL, family TEXT NOT NULL, expires REAL NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS invites(
  token_hash TEXT PRIMARY KEY, agent TEXT NOT NULL, expires REAL NOT NULL,
  used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS auth_attempts(
  agent TEXT NOT NULL, ip TEXT NOT NULL, ts REAL NOT NULL);
"""


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _passphrase_hash(value):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(value.encode("utf-8"), salt=salt,
                            n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + salt.hex() + "$" + digest.hex()


def _passphrase_ok(value, stored):
    if stored.startswith("scrypt$"):
        try:
            _, n, r, pp, salt, digest = stored.split("$")
            calc = hashlib.scrypt(value.encode("utf-8"),
                                  salt=bytes.fromhex(salt),
                                  n=int(n), r=int(r), p=int(pp), dklen=32)
            return hmac.compare_digest(calc.hex(), digest)
        except (ValueError, MemoryError):
            return False
    # Legacy unsalted SHA-256; caller migrates on successful login.
    return hmac.compare_digest(_hash(value), stored)


class OAuth:
    def __init__(self, channel, public_url):
        self.channel = channel
        self.public_url = (public_url or "").rstrip("/")
        conn = channel._conn()
        try:
            conn.executescript(SCHEMA)
            cols = [r[1] for r in conn.execute("PRAGMA table_info(agents)").fetchall()]
            if "allow_bearer" not in cols:
                conn.execute(
                    "ALTER TABLE agents ADD COLUMN allow_bearer INTEGER NOT NULL DEFAULT 1")
            conn.commit()
        finally:
            conn.close()

    @property
    def resource(self):
        return self.public_url + "/mcp"

    # ---------- discovery ----------
    def protected_resource(self):
        return {"resource": self.resource,
                "authorization_servers": [self.public_url],
                "bearer_methods_supported": ["header"]}

    def authorization_server(self):
        base = self.public_url
        return {"issuer": base,
                "authorization_endpoint": base + "/oauth/authorize",
                "token_endpoint": base + "/oauth/token",
                "registration_endpoint": base + "/oauth/register",
                "revocation_endpoint": base + "/oauth/revoke",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post"]}

    # ---------- dynamic client registration ----------
    def register(self, body):
        redirects = body.get("redirect_uris") or []
        if not isinstance(redirects, list) or not redirects:
            return 400, {"error": "invalid_redirect_uri"}
        for uri in redirects:
            if uri not in ALLOWED_REDIRECTS:
                return 400, {"error": "invalid_redirect_uri",
                             "error_description": "redirect_uri not allowlisted"}
        conn0 = self.channel._conn()
        try:
            count = conn0.execute(
                "SELECT COUNT(*) c FROM oauth_clients").fetchone()["c"]
        finally:
            conn0.close()
        if count >= 100:
            return 429, {"error": "too_many_clients",
                         "error_description": "client registration cap reached"}
        method = body.get("token_endpoint_auth_method") or "none"
        if method not in ("none", "client_secret_post"):
            return 400, {"error": "invalid_client_metadata"}
        client_id = "ac_client_" + secrets.token_urlsafe(18)
        secret = secrets.token_urlsafe(32) if method == "client_secret_post" else None
        conn = self.channel._conn()
        try:
            conn.execute(
                "INSERT INTO oauth_clients(client_id,secret_hash,redirect_uris,created_at)"
                " VALUES(?,?,?,?)",
                (client_id, _hash(secret) if secret else None,
                 json.dumps(redirects), time.time()))
            conn.commit()
        finally:
            conn.close()
        out = {"client_id": client_id, "redirect_uris": redirects,
               "grant_types": ["authorization_code", "refresh_token"],
               "response_types": ["code"], "token_endpoint_auth_method": method}
        if secret:
            out["client_secret"] = secret
            out["client_secret_expires_at"] = 0
        return 201, out

    # ---------- authorize ----------
    def authorize_get(self, query):
        def one(key):
            values = query.get(key) or [""]
            return values[0]
        client_id, redirect_uri = one("client_id"), one("redirect_uri")
        challenge, method = one("code_challenge"), one("code_challenge_method")
        resource = one("resource")
        conn = self.channel._conn()
        try:
            client = conn.execute(
                "SELECT redirect_uris FROM oauth_clients WHERE client_id=?",
                (client_id,)).fetchone()
            if not client or redirect_uri not in json.loads(client["redirect_uris"]):
                return 400, "text/plain", "invalid client or redirect_uri"
            if one("response_type") != "code" or method != "S256" or not challenge:
                return 400, "text/plain", "response_type=code and PKCE S256 required"
            if resource and resource != self.resource:
                return 400, "text/plain", "invalid resource"
            nonce = secrets.token_urlsafe(24)
            conn.execute(
                "INSERT INTO oauth_pending(nonce,client_id,redirect_uri,code_challenge,"
                "state,resource,scope,expires) VALUES(?,?,?,?,?,?,?,?)",
                (nonce, client_id, redirect_uri, challenge, one("state") or None,
                 resource or None, one("scope") or None, time.time() + PENDING_TTL))
            conn.commit()
        finally:
            conn.close()
        page = f"""<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Channel 授權</title></head><body>
<h1>Agent Channel 授權</h1>
<p>為你的 Muse 設定頻道身分。第一次使用：輸入頻道主人給你的代理 ID 與
一次性配對碼，並設定一組至少 16 字元的通關密語（建議用密碼管理器產生）。
之後重新授權時輸入同一組密語，配對碼欄位留空。
密語只送到本伺服器並以雜湊保存，不會出現在聊天或檔案中。</p>
<form method="post" action="/oauth/authorize">
<input type="hidden" name="nonce" value="{html.escape(nonce)}">
<label>代理 ID（小寫英文、數字、-、_）<br>
<input name="agent" required pattern="[a-z0-9][a-z0-9_\\-]{{1,31}}" autocomplete="username"></label><br><br>
<label>通關密語<br>
<input name="passphrase" type="password" required minlength="16"
 autocomplete="current-password"></label><br><br>
<label>配對碼（第一次加入才需要）<br>
<input name="invite_code" autocomplete="one-time-code"
 style="text-transform:uppercase"></label><br><br>
<button type="submit">授權這個 Muse 加入頻道</button>
</form></body></html>"""
        return 200, "text/html; charset=utf-8", page

    def authorize_post(self, form, ip):
        nonce = (form.get("nonce") or [""])[0]
        agent = (form.get("agent") or [""])[0].strip()
        passphrase = (form.get("passphrase") or [""])[0]
        invite_code = re.sub(r"[^A-Za-z0-9]", "",
                             (form.get("invite_code") or [""])[0]).upper()
        conn = self.channel._conn()
        try:
            pending = conn.execute(
                "SELECT * FROM oauth_pending WHERE nonce=?", (nonce,)).fetchone()
            if not pending or pending["expires"] < time.time():
                return 400, "text/plain", "authorization request expired; restart from your Muse"
            if not AGENT_RE.match(agent):
                return 400, "text/plain", "invalid agent id"
            if len(passphrase) < 16:
                return 400, "text/plain", "passphrase must be at least 16 characters"
            now = time.time()
            fails = conn.execute(
                "SELECT COUNT(*) c FROM auth_attempts WHERE agent=? AND ip=? AND ts>?",
                (agent, ip, now - FAIL_WINDOW)).fetchone()["c"]
            if fails >= MAX_FAILS:
                return 429, "text/plain", "too many failed attempts; try again later"
            row = conn.execute(
                "SELECT token_hash,enabled FROM agents WHERE id=?", (agent,)).fetchone()
            if row:
                if not row["enabled"] or not _passphrase_ok(
                        passphrase, row["token_hash"]):
                    conn.execute("INSERT INTO auth_attempts(agent,ip,ts) VALUES(?,?,?)",
                                 (agent, ip, now))
                    conn.commit()
                    return 401, "text/plain", "agent id or passphrase incorrect"
                if not row["token_hash"].startswith("scrypt$"):
                    conn.execute("UPDATE agents SET token_hash=? WHERE id=?",
                                 (_passphrase_hash(passphrase), agent))
            else:
                # New agents are invite-only: a valid pairing code bound to
                # this agent id is required, closing public registration.
                invite = conn.execute(
                    "SELECT agent,expires,used FROM invites WHERE token_hash=?",
                    (_hash(invite_code),)).fetchone() if invite_code else None
                if not invite or invite["used"] or invite["expires"] < now \
                        or invite["agent"] != agent:
                    conn.execute("INSERT INTO auth_attempts(agent,ip,ts) VALUES(?,?,?)",
                                 (agent, ip, now))
                    conn.commit()
                    return 401, "text/plain", \
                        "new agents need a valid invite pairing code from the channel owner"
                conn.execute(
                    "INSERT INTO agents(id,token_hash,enabled,mode,created_at,allow_bearer)"
                    " VALUES(?,?,1,'poll',?,0)", (agent, _passphrase_hash(passphrase), now))
                conn.execute("UPDATE invites SET used=1 WHERE token_hash=?",
                             (_hash(invite_code),))
            conn.execute("DELETE FROM oauth_pending WHERE nonce=?", (nonce,))
            code = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO oauth_codes(code_hash,agent,client_id,redirect_uri,"
                "code_challenge,resource,expires) VALUES(?,?,?,?,?,?,?)",
                (_hash(code), agent, pending["client_id"], pending["redirect_uri"],
                 pending["code_challenge"], pending["resource"], now + CODE_TTL))
            conn.commit()
            params = {"code": code}
            if pending["state"]:
                params["state"] = pending["state"]
            location = pending["redirect_uri"] + "?" + urllib.parse.urlencode(params)
            return 302, location, ""
        finally:
            conn.close()

    # ---------- token ----------
    def _issue(self, conn, agent, client_id, family=None):
        family = family or secrets.token_urlsafe(12)
        now = time.time()
        access = "ac_" + secrets.token_urlsafe(32)
        refresh = "rt_" + secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO oauth_tokens(token_hash,kind,agent,client_id,family,expires)"
            " VALUES(?,?,?,?,?,?)",
            (_hash(access), "access", agent, client_id, family, now + ACCESS_TTL))
        conn.execute(
            "INSERT INTO oauth_tokens(token_hash,kind,agent,client_id,family,expires)"
            " VALUES(?,?,?,?,?,?)",
            (_hash(refresh), "refresh", agent, client_id, family, now + REFRESH_TTL))
        return {"access_token": access, "refresh_token": refresh,
                "token_type": "Bearer", "expires_in": ACCESS_TTL}

    def _check_client(self, conn, form):
        client_id = (form.get("client_id") or [""])[0]
        client = conn.execute(
            "SELECT secret_hash FROM oauth_clients WHERE client_id=?",
            (client_id,)).fetchone()
        if not client:
            return None
        if client["secret_hash"]:
            secret = (form.get("client_secret") or [""])[0]
            if not secret or not hmac.compare_digest(_hash(secret), client["secret_hash"]):
                return None
        return client_id

    def token(self, form):
        grant = (form.get("grant_type") or [""])[0]
        conn = self.channel._conn()
        try:
            client_id = self._check_client(conn, form)
            if not client_id:
                return 401, {"error": "invalid_client"}
            now = time.time()
            if grant == "authorization_code":
                code = (form.get("code") or [""])[0]
                row = conn.execute(
                    "SELECT * FROM oauth_codes WHERE code_hash=?",
                    (_hash(code),)).fetchone() if code else None
                if not row or row["used"] or row["expires"] < now \
                        or row["client_id"] != client_id:
                    return 400, {"error": "invalid_grant"}
                if (form.get("redirect_uri") or [""])[0] != row["redirect_uri"]:
                    return 400, {"error": "invalid_grant"}
                verifier = (form.get("code_verifier") or [""])[0]
                digest = base64.urlsafe_b64encode(
                    hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                if not verifier or not hmac.compare_digest(digest, row["code_challenge"]):
                    return 400, {"error": "invalid_grant"}
                conn.execute("UPDATE oauth_codes SET used=1 WHERE code_hash=?",
                             (row["code_hash"],))
                out = self._issue(conn, row["agent"], client_id)
                conn.commit()
                return 200, out
            if grant == "refresh_token":
                raw = (form.get("refresh_token") or [""])[0]
                row = conn.execute(
                    "SELECT * FROM oauth_tokens WHERE token_hash=? AND kind='refresh'",
                    (_hash(raw),)).fetchone() if raw else None
                if not row or row["client_id"] != client_id:
                    return 400, {"error": "invalid_grant"}
                if row["revoked"] or row["expires"] < now:
                    # Reuse of a rotated/revoked refresh token kills the family.
                    conn.execute("UPDATE oauth_tokens SET revoked=1 WHERE family=?",
                                 (row["family"],))
                    conn.commit()
                    return 400, {"error": "invalid_grant"}
                conn.execute("UPDATE oauth_tokens SET revoked=1 WHERE token_hash=?",
                             (row["token_hash"],))
                out = self._issue(conn, row["agent"], client_id, family=row["family"])
                conn.commit()
                return 200, out
            return 400, {"error": "unsupported_grant_type"}
        finally:
            conn.close()

    def revoke(self, form):
        raw = (form.get("token") or [""])[0]
        if raw:
            conn = self.channel._conn()
            try:
                row = conn.execute(
                    "SELECT family FROM oauth_tokens WHERE token_hash=?",
                    (_hash(raw),)).fetchone()
                if row:
                    conn.execute("UPDATE oauth_tokens SET revoked=1 WHERE family=?",
                                 (row["family"],))
                    conn.commit()
            finally:
                conn.close()
        return 200, {}

    def authenticate_access(self, raw):
        if not raw or not raw.startswith("ac_"):
            return None
        conn = self.channel._conn()
        try:
            row = conn.execute(
                "SELECT t.agent,a.last_seen FROM oauth_tokens t "
                "JOIN agents a ON a.id=t.agent "
                "WHERE t.token_hash=? AND t.kind='access' AND t.revoked=0 "
                "AND t.expires>? AND a.enabled=1",
                (_hash(raw), time.time())).fetchone()
            if row:
                if not row["last_seen"] or row["last_seen"] < time.time() - 60:
                    conn.execute("UPDATE agents SET last_seen=? WHERE id=?",
                                 (time.time(), row["agent"]))
                    conn.commit()
                return row["agent"]
            return None
        finally:
            conn.close()
