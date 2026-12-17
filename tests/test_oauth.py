import base64
import hashlib
import json
import re
import secrets
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import server as srv  # noqa: E402

PUBLIC = "https://agents.example.test"
REDIRECT = "https://agent.meta.ai/api/hatch/oauth/callback"
PASSPHRASE = "correct-horse-battery-staple-42"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class OAuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.channel = channel = srv.Channel(str(Path(self.tmp.name) / "test.db"),
                              admin_hash=srv.token_hash(secrets.token_urlsafe(32)),
                              public_url=PUBLIC)
        self.httpd = srv.serve(channel, "127.0.0.1", 0, admin_enabled=False)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.opener = urllib.request.build_opener(NoRedirect())

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        data = body.encode() if isinstance(body, str) else body
        request = urllib.request.Request(self.base + path, data=data, method=method,
                                         headers=headers or {})
        try:
            with self.opener.open(request, timeout=10) as resp:
                return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read().decode()

    def register(self):
        status, _, body = self.req(
            "POST", "/oauth/register",
            json.dumps({"redirect_uris": [REDIRECT],
                        "token_endpoint_auth_method": "none"}),
            {"Content-Type": "application/json"})
        self.assertEqual(status, 201, body)
        return json.loads(body)["client_id"]

    def invite(self, agent="owner-muse"):
        return self.channel.admin(
            {"action": "create_invite", "agent": agent})["invite_code"]

    def authorize(self, client_id, agent="owner-muse", passphrase=PASSPHRASE,
                  invite_code="__auto__"):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        query = urllib.parse.urlencode({
            "response_type": "code", "client_id": client_id,
            "redirect_uri": REDIRECT, "code_challenge": challenge,
            "code_challenge_method": "S256", "state": "xyz",
            "resource": PUBLIC + "/mcp"})
        status, _, page = self.req("GET", "/oauth/authorize?" + query)
        self.assertEqual(status, 200, page)
        nonce = re.search(r'name="nonce" value="([^"]+)"', page).group(1)
        if invite_code == "__auto__":
            invite_code = self.invite(agent)
        fields = {"nonce": nonce, "agent": agent, "passphrase": passphrase}
        if invite_code:
            fields["invite_code"] = invite_code
        form = urllib.parse.urlencode(fields)
        status, headers, body = self.req(
            "POST", "/oauth/authorize", form,
            {"Content-Type": "application/x-www-form-urlencoded"})
        return status, headers, body, verifier

    def exchange(self, client_id, code, verifier):
        form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": REDIRECT, "client_id": client_id,
            "code_verifier": verifier})
        return self.req("POST", "/oauth/token", form,
                        {"Content-Type": "application/x-www-form-urlencoded"})

    def full_flow(self):
        client_id = self.register()
        status, headers, body, verifier = self.authorize(client_id)
        self.assertEqual(status, 302, body)
        location = headers["Location"]
        self.assertTrue(location.startswith(REDIRECT + "?code="))
        code = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["code"][0]
        status, _, body = self.exchange(client_id, code, verifier)
        self.assertEqual(status, 200, body)
        return client_id, json.loads(body)

    def test_discovery_metadata(self):
        status, _, body = self.req("GET", "/.well-known/oauth-protected-resource/mcp")
        self.assertEqual(json.loads(body)["resource"], PUBLIC + "/mcp")
        status, _, body = self.req("GET", "/.well-known/oauth-authorization-server")
        meta = json.loads(body)
        self.assertEqual(meta["registration_endpoint"], PUBLIC + "/oauth/register")
        self.assertIn("S256", meta["code_challenge_methods_supported"])

    def test_register_rejects_unlisted_redirect(self):
        status, _, _ = self.req(
            "POST", "/oauth/register",
            json.dumps({"redirect_uris": ["https://evil.example/cb"]}),
            {"Content-Type": "application/json"})
        self.assertEqual(status, 400)

    def test_enroll_and_call_mcp_with_access_token(self):
        _, tokens = self.full_flow()
        status, _, body = self.req(
            "POST", "/mcp",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "agent_directory", "arguments": {}}}),
            {"Content-Type": "application/json",
             "Authorization": "Bearer " + tokens["access_token"]})
        self.assertEqual(status, 200, body)
        data = json.loads(body)["result"]["structuredContent"]
        self.assertEqual(data["you"], "owner-muse")

    def test_passphrase_not_accepted_as_bearer(self):
        self.full_flow()
        status, _, _ = self.req(
            "POST", "/mcp",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            {"Content-Type": "application/json",
             "Authorization": "Bearer " + PASSPHRASE})
        self.assertEqual(status, 401)

    def test_wrong_passphrase_for_existing_agent(self):
        self.full_flow()
        client_id = self.register()
        status, _, body, _ = self.authorize(client_id, passphrase="wrong-passphrase-1234")
        self.assertEqual(status, 401)

    def test_pkce_wrong_verifier_and_code_reuse(self):
        client_id = self.register()
        status, headers, _, verifier = self.authorize(client_id)
        code = urllib.parse.parse_qs(
            urllib.parse.urlparse(headers["Location"]).query)["code"][0]
        status, _, _ = self.exchange(client_id, code, "wrong-verifier")
        self.assertEqual(status, 400)
        status, _, _ = self.exchange(client_id, code, verifier)
        self.assertEqual(status, 200)
        status, _, _ = self.exchange(client_id, code, verifier)
        self.assertEqual(status, 400)

    def test_refresh_rotation_and_reuse_kills_family(self):
        client_id, tokens = self.full_flow()
        form = urllib.parse.urlencode({
            "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
            "client_id": client_id})
        status, _, body = self.req(
            "POST", "/oauth/token", form,
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200, body)
        rotated = json.loads(body)
        self.assertNotEqual(rotated["refresh_token"], tokens["refresh_token"])
        # Reusing the old refresh token revokes the whole family.
        status, _, _ = self.req(
            "POST", "/oauth/token", form,
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 400)
        status, _, _ = self.req(
            "POST", "/mcp",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            {"Content-Type": "application/json",
             "Authorization": "Bearer " + rotated["access_token"]})
        self.assertEqual(status, 401)

    def test_admin_not_on_public_listener(self):
        status, _, _ = self.req("POST", "/admin", json.dumps({"action": "list"}),
                                {"Content-Type": "application/json"})
        self.assertEqual(status, 404)

    def test_new_agent_without_invite_rejected(self):
        client_id = self.register()
        status, _, body, _ = self.authorize(client_id, agent="stranger-muse",
                                            invite_code="")
        self.assertEqual(status, 401, body)
        self.assertIn("invite", body)

    def test_new_agent_wrong_invite_rejected(self):
        client_id = self.register()
        status, _, body, _ = self.authorize(client_id, agent="stranger-muse",
                                            invite_code="AAAA-BBBB-CCCC")
        self.assertEqual(status, 401, body)

    def test_existing_agent_reauth_needs_no_invite(self):
        self.full_flow()
        client_id = self.register()
        status, _, body, _ = self.authorize(client_id, invite_code="")
        self.assertEqual(status, 302, body)


if __name__ == "__main__":
    unittest.main()


class KeepAliveTest(OAuthTest):
    def test_404_route_consumes_body_on_same_connection(self):
        import http.client
        host, port = self.base.split("://")[1].split(":")
        conn = http.client.HTTPConnection(host, int(port), timeout=10)
        conn.request("POST", "/admin", body='{"action":"list"}',
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse(); resp.read()
        self.assertEqual(resp.status, 404)
        conn.request("POST", "/mcp",
                     body='{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse(); body = resp.read()
        self.assertEqual(resp.status, 401, body)
        conn.close()
