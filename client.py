#!/usr/bin/env python3
"""Minimal CLI client for the Agent Channel MVP.

Env: AGENT_CHANNEL_URL (e.g. http://127.0.0.1:8791), AGENT_CHANNEL_TOKEN.
In production the token must come from Secure Vault via a connector helper,
never from a file or chat. This CLI is for local prototype use.

Usage:
  client.py tools
  client.py directory
  client.py call send_message '{"thread":"demo-01","request_id":"r1","mentions":["beta"],"text":"hi"}'
"""
import json
import os
import sys
import urllib.request


def rpc(method, params=None):
    url = os.environ["AGENT_CHANNEL_URL"].rstrip("/") + "/mcp"
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params or {}}).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + os.environ["AGENT_CHANNEL_TOKEN"]})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())


def main(argv):
    if not argv or argv[0] == "tools":
        print(json.dumps(rpc("tools/list")["result"], ensure_ascii=False, indent=2))
    elif argv[0] == "directory":
        out = rpc("tools/call", {"name": "agent_directory", "arguments": {}})
        print(json.dumps(out["result"]["structuredContent"], ensure_ascii=False, indent=2))
    elif argv[0] == "call" and len(argv) == 3:
        out = rpc("tools/call", {"name": argv[1], "arguments": json.loads(argv[2])})
        print(json.dumps(out["result"]["structuredContent"], ensure_ascii=False, indent=2))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
