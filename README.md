# Credential rotation starter: revoke sessions and verify webhooks safely after a breach

Three Node.js scripts for the hour after a secret leaks from a Parse Server or Back4app backend:
check that a job is using the key you think it is, revoke sessions only after a dry run and a typed
approval, and accept webhooks during a planned rotation without reopening the door to replays.

**Measured on a local lab** (open-source Parse Server 7.5.2, synthetic users, December 19 and 22, 2026,
three runs each):

- After the master key was changed, **6 of 6 existing sessions still worked**, and a job still holding
  the old key got **HTTP 200 with 1 of 2 rows** instead of an error. Rotating a key does not log anyone
  out, and a stale key can fail quietly.
- `revoke-sessions.mjs` refused or dry-ran **9 of 9 unsafe calls** (missing mode, wrong host, wrong app,
  over the limit, no approval) and deleted 0 sessions in each.
- With people signing in while 1,000 sessions were being revoked, **0 sessions from before the run were
  left**, and every session created during the run kept working.

Not yet validated on a managed Back4app app.

Read the article: "How to Rotate API Keys and Secrets After a Security Breach" — link added at publication.

## What is in here

| File | What it does |
|---|---|
| `check-master-key.mjs` | Run at the start of any job. Exit 0 key accepted, 1 key rejected, 2 wrong host or server unreachable |
| `revoke-sessions.mjs` | Deletes `_Session` rows. Dry run by default; applies only with `MODE`, `EXPECT_APP_ID`, `EXPECT_HOST`, `MAX_SESSIONS` and the exact `APPROVE` line the dry run prints |
| `webhook-receiver.mjs` | HMAC webhook receiver: raw body, 5-minute timestamp window, replay and duplicate protection by event id (one process), size and type limits, a previous secret only with an end date at most 7 days away |
| `seed-sessions.mjs` | **Lab only.** Creates synthetic users and sessions on a throwaway backend |
| `incident-checklist.md` | A copyable incident checklist |

Requires Node.js 22 or newer. No dependencies.

## Deploy your own test backend

1. Create a free throwaway app: https://www.back4app.com/signup?utm_source=github&utm_campaign=credential-rotation-starter
2. Read its master key without echo, so it stays out of your shell history:
   ```bash
   read -rs PARSE_MASTER_KEY && export PARSE_MASTER_KEY
   export PARSE_SERVER_URL=https://parseapi.back4app.com PARSE_APP_ID=your-app-id EXPECT_HOST=parseapi.back4app.com
   ```
3. `node check-master-key.mjs` should print `master key accepted`.
4. `USERS=3 DEVICES=2 node seed-sessions.mjs > /dev/null` creates six synthetic sessions.
5. `MODE=all EXPECT_APP_ID=$PARSE_APP_ID node revoke-sessions.mjs` prints a dry run and the `APPROVE`
   line. A human reads it, then runs the same command with `APPROVE="…"` set to that line.

**Success:** the final line starts with `DONE:` and says `left from before the run: 0`.
**Cleanup:** delete the test app.

## Rules

- Test against a throwaway app with synthetic users before any real incident.
- Keys are typed with `read -rs`. Never put them in files, commits, chats or AI agents.
- In an incident, revoke exposed secrets first. Overlapping an old and a new secret is only for planned
  rotation of a secret that was **not** exposed.
- If your webhook provider publishes its own verification library, use it instead of `verify()`.

MIT licensed. Published by Back4app Engineering.
