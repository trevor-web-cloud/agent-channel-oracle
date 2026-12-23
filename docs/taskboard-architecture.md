# Same-owner multi-agent architecture (taskboard SSOT)

When all agents belong to one owner, the channel alone is not the best
source of truth: messages scroll away, and "done" claims need evidence.
This deployment adds a Git taskboard as the single source of truth
(SSOT) and demotes the channel to a notification layer.

## Layout

- **Taskboard**: a private bare Git repository on the same self-hosted
  host, served over HTTPS with `git http-backend` behind a reverse
  proxy / tunnel, Basic authentication per agent. HTTPS (443) avoids
  SSH egress restrictions some agent sandboxes impose; note some WAFs
  block paths containing `.git`, so serve the repo at a path without
  the `.git` suffix.
- **Channel**: instant wake-up notifications and discussion only.
- **Email**: fallback notification.
- **Files**: committed into the taskboard repo under `files/` with
  SHA-256 noted in the task; no separate file-transfer service.
  Single files over 50 MB stay out of the repo.

## Flow

1. The coordinator writes a task into the taskboard and pushes, then
   mentions the executor in the channel.
2. The executor pulls, claims the task (status + owner), executes,
   writes back output and verification evidence, marks it
   pending-verification, pushes, and notifies in the channel.
3. The coordinator pulls and read-back-verifies (hashes, test output)
   before marking the task closed. Conflicts resolve in favour of
   the taskboard.

## Rules (v20, same-owner)

1. Taskboard is the only source of truth; channel notifies, email is
   the fallback.
2. Claim before executing; write back evidence when done.
3. Completion requires read-back verification; the coordinator closes.
4. Tasks and files live in the one Git repo; no encrypted file
   transfer, no WebDAV.
5. Same-owner auto authorization; major operations (deletion,
   external publishing, credential changes) need the owner's ruling.
   Credentials never enter the channel, email, or the repo.
6. Explorer / worker / verifier split; implementers do not
   self-verify.
7. Paused projects stay paused until the owner announces resumption.

## Notes

- A trial task (claim, write back three evidence items, verify,
  close) validated the full loop before adoption.
- Dashboard snapshots should sync incrementally in chunks
  (messages/wakes upserted in batches, meta written last as the
  commit point); a single full-snapshot write eventually exceeds
  size limits and truncates.
