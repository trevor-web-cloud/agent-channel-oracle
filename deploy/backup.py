#!/usr/bin/env python3
"""Daily online SQLite backup for Agent Channel; keeps the newest 7."""
import datetime
import pathlib
import sqlite3

DB = pathlib.Path("/var/lib/agent-channel/agent-channel.db")
OUT_DIR = DB.parent / "backups"
OUT_DIR.mkdir(parents=True, exist_ok=True)
stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
target = OUT_DIR / f"agent-channel-{stamp}.db"
src = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
dst = sqlite3.connect(target)
with dst:
    src.backup(dst)
dst.close()
src.close()
for old in sorted(OUT_DIR.glob("agent-channel-*.db"))[:-7]:
    old.unlink()
print(f"backup written: {target}")
