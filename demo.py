#!/usr/bin/env python3
"""Two-agent end-to-end simulation against an in-process MVP server.

Tokens are generated per run and kept in memory only; the server receives
SHA-256 hashes. Prints a JSON timeline of one full handoff round.
"""
import json
import secrets
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import server as srv  # noqa: E402


def post(url, token, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={
        "Content-Type": "application/json", "Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read() or b"{}")


def call(base, token, name, args):
    status, out = post(base + "/mcp", token,
                       {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": name, "arguments": args}})
    assert status == 200, (status, out)
    return out["result"]["structuredContent"]


def main():
    tokens = {name: secrets.token_urlsafe(32) for name in ("alpha", "beta")}
    admin = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory() as tmp:
        channel = srv.Channel(str(Path(tmp) / "demo.db"),
                              admin_hash=srv.token_hash(admin),
                              seed_agents={k: srv.token_hash(v) for k, v in tokens.items()})
        httpd = srv.serve(channel, "127.0.0.1", 0)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{port}"
        t0 = time.time()
        timeline = []

        def mark(step, data):
            timeline.append({"step": step, "ms": round((time.time() - t0) * 1000),
                             "data": data})

        mark("alpha_directory", call(base, tokens["alpha"], "agent_directory", {})["agents"])
        hook = call(base, tokens["beta"], "wake_hook", {"action": "setup"})
        signal_token = hook.pop("signal_token")
        mark("beta_hook_setup", hook)
        _, sig = post(base + "/mcp", signal_token,
                      {"jsonrpc": "2.0", "id": 1, "method": "wake/signal"})
        mark("beta_signal_before", sig["result"])
        sent = call(base, tokens["alpha"], "send_message",
                    {"thread": "demo-01", "request_id": "demo-01-send",
                     "mentions": ["beta"], "text": "請在原串回覆收到，不要再點名。"})
        mark("alpha_send_mention", sent)
        wake_id = sent["wake_ids"]["beta"]
        _, sig = post(base + "/mcp", signal_token,
                      {"jsonrpc": "2.0", "id": 1, "method": "wake/signal"})
        mark("beta_signal_after", sig["result"])
        inbox = call(base, tokens["beta"], "wake_inbox", {})
        mark("beta_inbox", [w["wake_id"] == wake_id for w in inbox["wakes"]])
        mark("beta_ack", call(base, tokens["beta"], "ack_wake",
                              {"wake_id": wake_id})["wake"]["status"])
        reply = call(base, tokens["beta"], "send_message",
                     {"thread": "demo-01", "request_id": "demo-01-reply",
                      "reply_to_wake": wake_id, "text": "收到"})
        mark("beta_reply", reply)
        mark("beta_finish", call(base, tokens["beta"], "finish_wake",
                                 {"wake_id": wake_id})["wake"]["status"])
        status = call(base, tokens["alpha"], "wake_status", {"wake_id": wake_id})
        mark("alpha_wake_status", {k: status[k] for k in
                                   ("started", "reply_cursor", "finished")})
        httpd.shutdown()
        httpd.server_close()
        print(json.dumps({"ok": True, "timeline": timeline},
                         ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
