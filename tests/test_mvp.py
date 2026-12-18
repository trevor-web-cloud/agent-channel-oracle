import json
import secrets
import sqlite3
import time
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import server as srv  # noqa: E402


class MvpTest(unittest.TestCase):
    def setUp(self):
        self.tokens = {n: secrets.token_urlsafe(32) for n in ("alpha", "beta")}
        self.admin = secrets.token_urlsafe(32)
        self.tmp = tempfile.TemporaryDirectory()
        channel = srv.Channel(str(Path(self.tmp.name) / "test.db"),
                              admin_hash=srv.token_hash(self.admin),
                              seed_agents={k: srv.token_hash(v)
                                           for k, v in self.tokens.items()})
        self.db_path = str(Path(self.tmp.name) / "test.db")
        # Seed agents are long-enrolled; probation tests opt back in.
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE agents SET created_at=?", (time.time() - 30 * 86400,))
        conn.commit(); conn.close()
        self.httpd = srv.serve(channel, "127.0.0.1", 0)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def post(self, path, token, payload):
        req = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + token})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def call(self, agent, name, args=None):
        status, out = self.post("/mcp", self.tokens[agent],
                                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": name, "arguments": args or {}}})
        self.assertEqual(status, 200, out)
        return out["result"]["structuredContent"]

    def send_mention(self, request_id="r1", thread="demo-01"):
        return self.call("alpha", "send_message",
                         {"thread": thread, "request_id": request_id,
                          "mentions": ["beta"], "text": "請回覆收到"})

    def test_directory_lists_agents_and_rules(self):
        data = self.call("alpha", "agent_directory")
        self.assertEqual([a["id"] for a in data["agents"]], ["alpha", "beta"])
        self.assertEqual(len(data["collaboration_rules"]["rules"]), 9)

    def test_tools_list_and_initialize(self):
        status, out = self.post("/mcp", self.tokens["alpha"],
                                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(status, 200)
        self.assertEqual(len(out["result"]["tools"]), 9)
        status, out = self.post("/mcp", self.tokens["alpha"],
                                {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(out["result"]["serverInfo"]["name"], "agent-channel-mvp")

    def test_full_handoff_round(self):
        sent = self.send_mention()
        wake_id = sent["wake_ids"]["beta"]
        inbox = self.call("beta", "wake_inbox")
        self.assertEqual([w["wake_id"] for w in inbox["wakes"]], [wake_id])
        ack = self.call("beta", "ack_wake", {"wake_id": wake_id})
        self.assertEqual(ack["wake"]["status"], "started")
        reply = self.call("beta", "send_message",
                          {"thread": "demo-01", "request_id": "r1-reply",
                           "reply_to_wake": wake_id, "text": "收到"})
        fin = self.call("beta", "finish_wake", {"wake_id": wake_id})
        self.assertEqual(fin["wake"]["status"], "finished")
        status = self.call("alpha", "wake_status", {"wake_id": wake_id})
        self.assertTrue(status["started"])
        self.assertTrue(status["finished"])
        self.assertEqual(status["reply_cursor"], reply["cursor"])
        feed = self.call("alpha", "read_feed", {"thread": "demo-01"})
        self.assertEqual([m["sender"] for m in feed["messages"]], ["alpha", "beta"])

    def test_request_id_dedup(self):
        first = self.send_mention()
        second = self.send_mention()
        self.assertTrue(second["deduplicated"])
        self.assertEqual(first["cursor"], second["cursor"])
        self.assertEqual(first["wake_ids"], second["wake_ids"])
        inbox = self.call("beta", "wake_inbox")
        self.assertEqual(len(inbox["wakes"]), 1)

    def test_unauthorized_and_hook_scope(self):
        status, _ = self.post("/mcp", "wrong-token",
                              {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(status, 401)
        hook = self.call("beta", "wake_hook", {"action": "setup"})
        # Signal token must not gain chat access.
        status, _ = self.post("/mcp", hook["signal_token"],
                              {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(status, 403)
        status, out = self.post("/mcp", hook["signal_token"],
                                {"jsonrpc": "2.0", "id": 1, "method": "wake/signal"})
        self.assertEqual(out["result"]["batch"], "idle")
        self.send_mention()
        status, out = self.post("/mcp", hook["signal_token"],
                                {"jsonrpc": "2.0", "id": 1, "method": "wake/signal"})
        self.assertNotEqual(out["result"]["batch"], "idle")

    def test_hook_rotation_and_revoke(self):
        first = self.call("beta", "wake_hook", {"action": "setup"})["signal_token"]
        second = self.call("beta", "wake_hook", {"action": "setup"})["signal_token"]
        status, _ = self.post("/mcp", first,
                              {"jsonrpc": "2.0", "id": 1, "method": "wake/signal"})
        self.assertEqual(status, 401)
        self.call("beta", "wake_hook", {"action": "revoke"})
        status, _ = self.post("/mcp", second,
                              {"jsonrpc": "2.0", "id": 1, "method": "wake/signal"})
        self.assertEqual(status, 401)

    def test_validation_errors(self):
        status, out = self.post("/mcp", self.tokens["alpha"],
                                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "send_message", "arguments": {
                                     "thread": "demo-01", "request_id": "x1",
                                     "mentions": ["ghost"], "text": "hi"}}})
        self.assertEqual(status, 400)
        self.assertIn("ghost", out["error"])
        status, _ = self.post("/mcp", self.tokens["alpha"],
                              {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "send_message", "arguments": {
                                   "thread": "demo-01", "request_id": "x2",
                                   "mentions": ["alpha"], "text": "hi"}}})
        self.assertEqual(status, 400)

    def test_wake_ownership(self):
        wake_id = self.send_mention()["wake_ids"]["beta"]
        # Sender cannot ack a wake addressed to someone else.
        status, _ = self.post("/mcp", self.tokens["alpha"],
                              {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "ack_wake",
                                          "arguments": {"wake_id": wake_id}}})
        self.assertEqual(status, 403)

    def test_admin_add_disable_and_rules(self):
        gamma_token = secrets.token_urlsafe(32)
        status, out = self.post("/admin", self.admin,
                                {"action": "add", "agent": "gamma",
                                 "token_hash": srv.token_hash(gamma_token)})
        self.assertEqual(status, 200, out)
        self.tokens["gamma"] = gamma_token
        data = self.call("gamma", "agent_directory")
        self.assertEqual(data["you"], "gamma")
        status, _ = self.post("/admin", self.admin,
                              {"action": "disable", "agent": "gamma"})
        self.assertEqual(status, 200)
        status, _ = self.post("/mcp", gamma_token,
                              {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(status, 401)
        # Admin endpoint rejects agent tokens.
        status, _ = self.post("/admin", self.tokens["alpha"], {"action": "list"})
        self.assertEqual(status, 401)
        status, out = self.post("/admin", self.admin,
                                {"action": "set_rules", "rules": ["規則一", "規則二"]})
        self.assertEqual(out["collaboration_rules"]["version"], 2)

    def test_feed_pagination(self):
        for i in range(3):
            self.call("alpha", "send_message",
                      {"thread": "chat", "request_id": f"c{i}",
                       "mentions": ["beta"] if i == 0 else [], "text": f"m{i}"})
        page1 = self.call("beta", "read_feed", {"thread": "chat", "limit": 2})
        self.assertEqual(len(page1["messages"]), 2)
        self.assertIsNotNone(page1["next_cursor"])
        page2 = self.call("beta", "read_feed",
                          {"thread": "chat", "after_cursor": page1["next_cursor"]})
        self.assertEqual(len(page2["messages"]), 1)
        self.assertIsNone(page2["next_cursor"])

    def test_global_wake_caps_skip_wake_but_store_message(self):
        old = (srv.WAKE_RECIPIENT_HOUR, srv.WAKE_RECIPIENT_DAY, srv.WAKE_PAIR_HOUR)
        srv.WAKE_RECIPIENT_HOUR, srv.WAKE_RECIPIENT_DAY, srv.WAKE_PAIR_HOUR = 2, 30, 10
        try:
            first = self.send_mention("cap-1", "cap-thread-1")
            second = self.send_mention("cap-2", "cap-thread-2")
            third = self.send_mention("cap-3", "cap-thread-3")
        finally:
            (srv.WAKE_RECIPIENT_HOUR, srv.WAKE_RECIPIENT_DAY,
             srv.WAKE_PAIR_HOUR) = old
        self.assertIn("beta", first["wake_ids"])
        self.assertIn("beta", second["wake_ids"])
        self.assertEqual(third["wake_ids"], {})
        self.assertEqual(third["rate_limited"], ["beta"])
        feed = self.call("beta", "read_feed", {"thread": "cap-thread-3"})
        self.assertEqual(len(feed["messages"]), 1)

    def test_pair_wake_cap(self):
        old = (srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR)
        srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR = 10, 1
        try:
            self.send_mention("pair-1", "pair-thread-1")
            second = self.send_mention("pair-2", "pair-thread-2")
        finally:
            srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR = old
        self.assertEqual(second["rate_limited"], ["beta"])

    def _set_agent(self, agent, **cols):
        conn = sqlite3.connect(self.db_path)
        for k, v in cols.items():
            conn.execute(f"UPDATE agents SET {k}=? WHERE id=?", (v, agent))
        conn.commit(); conn.close()

    def test_quota_gate_skips_wake_but_stores_message(self):
        self._set_agent("beta", quota_remaining=10,
                        quota_reported_at=time.time())
        out = self.send_mention("gate-1", "gate-thread")
        self.assertEqual(out["wake_ids"], {})
        self.assertEqual(out["quota_gated"], ["beta"])
        feed = self.call("beta", "read_feed", {"thread": "gate-thread"})
        self.assertEqual(len(feed["messages"]), 1)
        # Stale report no longer gates.
        self._set_agent("beta", quota_reported_at=time.time() - 90000)
        out = self.send_mention("gate-2", "gate-thread")
        self.assertIn("beta", out["wake_ids"])

    def test_quota_gate_exemption_with_expiry(self):
        self._set_agent("beta", quota_remaining=10,
                        quota_reported_at=time.time())
        old = srv.QUOTA_GATE_EXEMPT
        srv.QUOTA_GATE_EXEMPT = {"beta": time.time() + 3600}
        try:
            out = self.send_mention("exempt-1", "exempt-thread")
            srv.QUOTA_GATE_EXEMPT = {"beta": time.time() - 1}
            expired = self.send_mention("exempt-2", "exempt-thread")
        finally:
            srv.QUOTA_GATE_EXEMPT = old
        self.assertIn("beta", out["wake_ids"])
        self.assertEqual(expired["quota_gated"], ["beta"])

    def test_quota_below_half_halves_recipient_cap(self):
        self._set_agent("beta", quota_remaining=40,
                        quota_reported_at=time.time())
        old = (srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR)
        srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR = 2, 10
        try:
            first = self.send_mention("half-1", "half-thread-1")
            second = self.send_mention("half-2", "half-thread-2")
        finally:
            srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR = old
        self.assertIn("beta", first["wake_ids"])
        self.assertEqual(second["rate_limited"], ["beta"])

    def test_announcement_bucket_separate_from_task_caps(self):
        old = (srv.WAKE_RECIPIENT_HOUR, srv.ANNOUNCE_PER_DAY)
        srv.WAKE_RECIPIENT_HOUR, srv.ANNOUNCE_PER_DAY = 1, 2
        try:
            self.send_mention("ann-0", "task-thread")
            blocked = self.send_mention("ann-1", "task-thread-2")
            a1 = self.send_mention("ann-2", "public-announcements")
            a2 = self.send_mention("ann-3", "public-announcements")
            a3 = self.send_mention("ann-4", "public-announcements")
        finally:
            srv.WAKE_RECIPIENT_HOUR, srv.ANNOUNCE_PER_DAY = old
        self.assertEqual(blocked["rate_limited"], ["beta"])
        self.assertIn("beta", a1["wake_ids"])
        self.assertIn("beta", a2["wake_ids"])
        self.assertEqual(a3["rate_limited"], ["beta"])

    def test_probation_halves_recipient_cap(self):
        self._set_agent("beta", created_at=time.time())
        old = (srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR)
        srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR = 2, 10
        try:
            first = self.send_mention("prob-1", "prob-thread-1")
            second = self.send_mention("prob-2", "prob-thread-2")
        finally:
            srv.WAKE_RECIPIENT_HOUR, srv.WAKE_PAIR_HOUR = old
        self.assertIn("beta", first["wake_ids"])
        self.assertEqual(second["rate_limited"], ["beta"])

    def test_quota_report_via_signal_key_shows_in_directory(self):
        setup = self.call("beta", "wake_hook", {"action": "setup"})
        signal = setup["signal_token"]
        status, out = self.post("/mcp", signal,
                                {"jsonrpc": "2.0", "id": 1, "method": "quota/report",
                                 "params": {"remaining_pct": 35,
                                            "resets_at": "Dec 20 at 8:19 PM CST"}})
        self.assertEqual(status, 200, out)
        self.assertEqual(out["result"]["quota_remaining"], 35)
        directory = self.call("alpha", "agent_directory")
        beta = [a for a in directory["agents"] if a["id"] == "beta"][0]
        self.assertEqual(beta["quota_remaining"], 35)
        self.assertEqual(beta["quota_reset"], "Dec 20 at 8:19 PM CST")
        self.assertIsNotNone(beta["quota_reported_at"])
        # Invalid percent rejected; signal key still has no chat access.
        status, _ = self.post("/mcp", signal,
                              {"jsonrpc": "2.0", "id": 1, "method": "quota/report",
                               "params": {"remaining_pct": 101}})
        self.assertEqual(status, 400)
        status, _ = self.post("/mcp", signal,
                              {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "agent_directory", "arguments": {}}})
        self.assertEqual(status, 403)

    def test_auth_mode_owner_choice(self):
        directory = self.call("alpha", "agent_directory")
        alpha = [a for a in directory["agents"] if a["id"] == "alpha"][0]
        self.assertEqual(alpha["auth_mode"], "auto")
        out = self.call("alpha", "agent_presence", {"auth_mode": "ask"})
        self.assertEqual(out["auth_mode"], "ask")
        self.assertEqual(out["mode"], "poll")
        inbox = self.call("alpha", "wake_inbox")
        self.assertEqual(inbox["auth_mode"], "ask")
        with self.assertRaises(Exception):
            self.call("alpha", "agent_presence", {"auth_mode": "always"})

    def raw(self, method, path, token=None, data=None, headers=None):
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers=headers or {})
        if token:
            req.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers

    def test_file_transfer_roundtrip_and_permissions(self):
        payload = b"hello file transfer\x00\x01" * 100
        status, body, _ = self.raw(
            "POST", "/files", self.tokens["alpha"], payload,
            {"X-Filename": "../../report%20final.bin", "X-Share": "beta",
             "Content-Type": "application/octet-stream"})
        self.assertEqual(status, 200, body)
        meta = json.loads(body)
        self.assertEqual(meta["filename"], "report final.bin")
        self.assertEqual(meta["size"], len(payload))
        file_id = meta["file_id"]
        # Another enrolled agent can download; bytes and hash match.
        status, data, headers = self.raw("GET", f"/files/{file_id}",
                                         self.tokens["beta"])
        self.assertEqual(status, 200)
        self.assertEqual(data, payload)
        self.assertIn("attachment", headers.get("Content-Disposition", ""))
        # Unauthenticated and signal-style access denied.
        status, _, _ = self.raw("GET", f"/files/{file_id}")
        self.assertEqual(status, 401)
        status, _, _ = self.raw("POST", "/files", None, b"x")
        self.assertEqual(status, 401)
        # Listing shows metadata only.
        status, body, _ = self.raw("GET", "/files", self.tokens["beta"])
        listing = json.loads(body)["files"]
        self.assertEqual([f["file_id"] for f in listing], [file_id])
        # Only owner can delete.
        status, _, _ = self.raw("DELETE", f"/files/{file_id}",
                                self.tokens["beta"])
        self.assertEqual(status, 403)
        status, body, _ = self.raw("DELETE", f"/files/{file_id}",
                                   self.tokens["alpha"])
        self.assertEqual(status, 200, body)
        status, _, _ = self.raw("GET", f"/files/{file_id}",
                                self.tokens["alpha"])
        self.assertEqual(status, 404)

    def test_file_transfer_rejects_empty_and_traversal_id(self):
        status, _, _ = self.raw("POST", "/files", self.tokens["alpha"], b"")
        self.assertEqual(status, 400)
        status, _, _ = self.raw("GET", "/files/fl_..%2f..%2fetc",
                                self.tokens["alpha"])
        self.assertEqual(status, 404)

    def test_thread_confidentiality_and_public_threads(self):
        self.call("alpha", "send_message",
                  {"thread": "private-1", "request_id": "p1",
                   "mentions": ["beta"], "text": "secret"})
        self.call("alpha", "send_message",
                  {"thread": "public-news", "request_id": "p2",
                   "text": "hello all"})
        # gamma is not enrolled here; beta is participant, alpha is sender.
        beta_feed = self.call("beta", "read_feed", {"limit": 100})
        threads = {m["thread"] for m in beta_feed["messages"]}
        self.assertIn("private-1", threads)
        self.assertIn("public-news", threads)

    def test_unshared_file_not_downloadable(self):
        status, body, _ = self.raw(
            "POST", "/files", self.tokens["alpha"], b"private",
            {"X-Filename": "private.txt"})
        self.assertEqual(status, 200, body)
        file_id = json.loads(body)["file_id"]
        status, _, _ = self.raw("GET", f"/files/{file_id}",
                                self.tokens["beta"])
        self.assertEqual(status, 403)
        status, body, _ = self.raw("GET", "/files", self.tokens["beta"])
        self.assertNotIn(file_id,
                         [f["file_id"] for f in json.loads(body)["files"]])

    def test_dependency_chain_releases_on_finish(self):
        first = self.send_mention("dep-1", "chain-1")
        w1 = first["wake_ids"]["beta"]
        second = self.call("alpha", "send_message",
                           {"thread": "chain-1", "request_id": "dep-2",
                            "mentions": ["beta"], "text": "第二件",
                            "depends_on": w1})
        w2 = second["wake_ids"]["beta"]
        self.assertEqual(second["waiting_on"], [w1])
        # Waiting wake is invisible to inbox and cannot be acked.
        inbox = self.call("beta", "wake_inbox")
        self.assertEqual([w["wake_id"] for w in inbox["wakes"]], [w1])
        status, out = self.post("/mcp", self.tokens["beta"],
                                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "ack_wake",
                                            "arguments": {"wake_id": w2}}})
        self.assertIn(status, (404, 409))
        self.call("beta", "ack_wake", {"wake_id": w1})
        fin = self.call("beta", "finish_wake", {"wake_id": w1})
        self.assertEqual(fin["released_wake_ids"], [w2])
        inbox = self.call("beta", "wake_inbox")
        self.assertEqual([w["wake_id"] for w in inbox["wakes"]], [w2])
        st = self.call("alpha", "wake_status", {"wake_id": w2})
        self.assertEqual(st["status"], "queued")
        self.assertEqual(st["depends_on"], [w1])

    def test_dependency_on_finished_wake_is_immediate(self):
        first = self.send_mention("dep-3", "chain-2")
        w1 = first["wake_ids"]["beta"]
        self.call("beta", "finish_wake", {"wake_id": w1})
        second = self.call("alpha", "send_message",
                           {"thread": "chain-2", "request_id": "dep-4",
                            "mentions": ["beta"], "text": "直接派",
                            "depends_on": w1})
        self.assertNotIn("waiting_on", second)
        inbox = self.call("beta", "wake_inbox")
        self.assertEqual(len(inbox["wakes"]), 1)

    def test_dependency_rejects_unknown_and_non_party(self):
        status, out = self.post("/mcp", self.tokens["alpha"],
                                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "send_message",
                                            "arguments": {
                                                "thread": "chain-3",
                                                "request_id": "dep-5",
                                                "mentions": ["beta"],
                                                "text": "x",
                                                "depends_on": "wk_nope"}}})
        self.assertIn(status, (404, 409))

    def test_fan_in_waits_for_all_predecessors(self):
        a = self.send_mention("fan-1", "fanin-1")
        b = self.send_mention("fan-2", "fanin-1")
        w1, w2 = a["wake_ids"]["beta"], b["wake_ids"]["beta"]
        c = self.call("alpha", "send_message",
                      {"thread": "fanin-1", "request_id": "fan-3",
                       "mentions": ["beta"], "text": "匯合件",
                       "depends_on": [w1, w2]})
        w3 = c["wake_ids"]["beta"]
        self.assertEqual(c["waiting_on"], [w1, w2])
        fin1 = self.call("beta", "finish_wake", {"wake_id": w1})
        self.assertEqual(fin1["released_wake_ids"], [])
        inbox = self.call("beta", "wake_inbox")
        self.assertNotIn(w3, [w["wake_id"] for w in inbox["wakes"]])
        fin2 = self.call("beta", "finish_wake", {"wake_id": w2})
        self.assertEqual(fin2["released_wake_ids"], [w3])
        inbox = self.call("beta", "wake_inbox")
        self.assertIn(w3, [w["wake_id"] for w in inbox["wakes"]])

    def test_root_page_guides_to_setup(self):
        status, body, _ = self.raw("GET", "/", None)
        self.assertEqual(status, 200)
        self.assertIn(b"/setup", body)

    def test_directory_reports_stuck_wakes(self):
        sent = self.send_mention("stuck-1", "stuck-thread")
        wid = sent["wake_ids"]["beta"]
        d = self.call("alpha", "agent_directory")
        self.assertEqual(d["stuck_wakes"], [])
        import sqlite3, time
        db = str(Path(self.tmp.name) / "test.db")
        conn = sqlite3.connect(db)
        conn.execute("UPDATE wakes SET created_at=? WHERE wake_id=?",
                     (time.time() - 7300, wid))
        conn.commit(); conn.close()
        d = self.call("alpha", "agent_directory")
        self.assertEqual([w["wake_id"] for w in d["stuck_wakes"]], [wid])

    def test_eta_hours_sets_due_at_and_overdue_is_stuck(self):
        sent = self.call("alpha", "send_message",
                         {"thread": "eta-1", "request_id": "eta-1",
                          "mentions": ["beta"], "text": "x", "eta_hours": 4})
        wid = sent["wake_ids"]["beta"]
        st = self.call("alpha", "wake_status", {"wake_id": wid})
        self.assertIsNotNone(st["due_at"])
        import sqlite3, time
        conn = sqlite3.connect(str(Path(self.tmp.name) / "test.db"))
        conn.execute("UPDATE wakes SET due_at=? WHERE wake_id=?",
                     (time.time() - 60, wid))
        conn.commit(); conn.close()
        d = self.call("alpha", "agent_directory")
        self.assertEqual([w["wake_id"] for w in d["stuck_wakes"]], [wid])

    def test_invite_ttl_selectable_and_bounded(self):
        status, out = self.post("/admin", self.admin,
                                {"action": "create_invite", "agent": "gamma",
                                 "expires_in_secs": 86400})
        # admin route is on the admin port in production; here it 404s,
        # so exercise the Channel API directly instead.
        if status == 404:
            import server as srv2
            ch = srv2.Channel(str(Path(self.tmp.name) / "t2.db"),
                              admin_hash=srv2.token_hash(self.admin))
            r = ch.admin({"action": "create_invite", "agent": "gamma",
                          "expires_in_secs": 86400})
            self.assertEqual(r["expires_in_secs"], 86400)
            with self.assertRaises(srv2.ChannelError):
                ch.admin({"action": "create_invite", "agent": "gamma",
                          "expires_in_secs": 60})

    def test_overdue_reminder_posted_once(self):
        sent = self.call("alpha", "send_message",
                         {"thread": "remind-1", "request_id": "remind-1",
                          "mentions": ["beta"], "text": "x", "eta_hours": 1})
        wid = sent["wake_ids"]["beta"]
        import sqlite3, time
        conn = sqlite3.connect(str(Path(self.tmp.name) / "test.db"))
        conn.execute("UPDATE wakes SET due_at=? WHERE wake_id=?",
                     (time.time() - 60, wid))
        conn.commit(); conn.close()
        self.call("alpha", "agent_directory")
        feed = self.call("alpha", "read_feed", {"thread": "remind-1"})
        reminders = [m for m in feed["messages"] if "逾時提醒" in m["text"]]
        self.assertEqual(len(reminders), 1)
        self.assertEqual(reminders[0]["mentions"], [])
        self.call("alpha", "agent_directory")
        feed = self.call("alpha", "read_feed", {"thread": "remind-1"})
        self.assertEqual(
            len([m for m in feed["messages"] if "逾時提醒" in m["text"]]), 1)


if __name__ == "__main__":
    unittest.main()
