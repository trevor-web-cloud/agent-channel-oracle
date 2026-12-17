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


class SetupTest(unittest.TestCase):
    def setUp(self):
        self.admin = secrets.token_urlsafe(32)
        self.tmp = tempfile.TemporaryDirectory()
        channel = srv.Channel(str(Path(self.tmp.name) / "test.db"),
                              admin_hash=srv.token_hash(self.admin),
                              public_url="https://agents.example.test")
        self.httpd = srv.serve(channel, "127.0.0.1", 0, admin_enabled=True)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown(); self.httpd.server_close(); self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        request = urllib.request.Request(
            self.base + path,
            data=body.encode() if isinstance(body, str) else body,
            method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_invite_setup_and_bearer(self):
        status, body = self.req(
            "POST", "/admin",
            json.dumps({"action": "create_invite", "agent": "owner-muse"}),
            {"Content-Type": "application/json",
             "Authorization": "Bearer " + self.admin})
        self.assertEqual(status, 200, body)
        invite = json.loads(body)
        status, page = self.req("GET", invite["setup_path"])
        self.assertEqual(status, 200)
        self.assertIn("配對碼", page)
        form = urllib.parse.urlencode(
            {"agent": "owner-muse", "code": invite["invite_code"]})
        status, page = self.req("POST", "/setup", form,
                                {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200, page)
        key = re.search(r"<code[^>]*>([^<]+)</code>", page).group(1)
        # Bearer key works on /mcp.
        status, body = self.req(
            "POST", "/mcp",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "agent_directory", "arguments": {}}}),
            {"Content-Type": "application/json", "Authorization": "Bearer " + key})
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["result"]["structuredContent"]["you"],
                         "owner-muse")
        # Invite is single-use.
        status, _ = self.req("POST", "/setup", form,
                             {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 400)
        # Wrong code rejected.
        bad = urllib.parse.urlencode({"agent": "owner-muse", "code": "AAAA-BBBB-CCCC"})
        status, _ = self.req("POST", "/setup", bad,
                             {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 400)

    def test_bad_invite_rejected(self):
        form = urllib.parse.urlencode({"agent": "owner-muse", "code": "NOPE"})
        status, _ = self.req("POST", "/setup", form,
                             {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
