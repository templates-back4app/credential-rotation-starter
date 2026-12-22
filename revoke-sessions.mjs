// Stack: Node.js 22+ | Parse Server 7.x REST API | File: revoke-sessions.mjs
// Deletes _Session rows so the session tokens stop working. Dry run by default.
//   MODE=users USER_IDS=id1,id2   or   MODE=all
//   EXPECT_APP_ID and EXPECT_HOST must match the target. MAX_SESSIONS caps the run (default 500).
//   To apply, set APPROVE to the exact line the dry run prints.
// Only sessions that exist when the run starts are deleted; newer ones are counted, not touched.
const env = process.env;
const fail = (code, msg) => { console.error(msg); process.exit(code); };
for (const k of ['PARSE_SERVER_URL', 'PARSE_APP_ID', 'PARSE_MASTER_KEY', 'EXPECT_APP_ID', 'EXPECT_HOST']) {
  if (!env[k]) fail(2, `Set ${k}.`);
}
const base = env.PARSE_SERVER_URL.replace(/\/$/, '');
const host = new URL(base).host;
if (host !== env.EXPECT_HOST) fail(2, `wrong target: ${host}, expected ${env.EXPECT_HOST}`);
if (env.PARSE_APP_ID !== env.EXPECT_APP_ID) fail(2, `wrong app: ${env.PARSE_APP_ID}, expected ${env.EXPECT_APP_ID}`);
const userIds = (env.USER_IDS || '').split(',').map((s) => s.trim()).filter(Boolean);
if (env.MODE === 'users' && userIds.length === 0) fail(2, 'MODE=users needs USER_IDS.');
if (env.MODE !== 'users' && env.MODE !== 'all') fail(2, 'Set MODE=users (with USER_IDS) or MODE=all.');
const max = Number(env.MAX_SESSIONS || 500);
const maxBatches = Number(env.MAX_BATCHES || Infinity);
const mount = new URL(base).pathname.replace(/\/$/, '');
const headers = { 'X-Parse-Application-Id': env.PARSE_APP_ID, 'X-Parse-Master-Key': env.PARSE_MASTER_KEY,
  'Content-Type': 'application/json' };

async function call(method, path, body) {
  let res;
  try {
    res = await fetch(base + path, { method, headers, body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(15000) });
  } catch (err) {
    fail(3, `could not reach ${host} (${err.cause?.code || err.name}); nothing more was deleted`);
  }
  if (res.status === 401 || res.status === 403) fail(1, `master key rejected by ${host} (${res.status})`);
  const json = await res.json().catch(() => ({}));
  if (!res.ok) fail(3, `${method} ${path.split('?')[0]} -> ${res.status} ${json.code ?? ''} ${json.error ?? ''}`);
  return json;
}
// Fail closed before anything else: a stale master key is not an error on most endpoints.
{
  const res = await fetch(`${base}/schemas`, { headers, signal: AbortSignal.timeout(15000) })
    .catch((err) => fail(3, `could not reach ${host} (${err.cause?.code || err.name}); nothing deleted`));
  if (res.status === 401 || res.status === 403) fail(1, `master key rejected by ${host} (${res.status}); nothing deleted`);
  if (res.status !== 200) fail(3, `unexpected ${res.status} from ${host}; nothing deleted`);
}
// Scope is the sessions that exist when the run starts: up to the newest createdAt, read from the
// server. Sessions created after that are not deleted; the summary counts them.
const newest = (await call('GET', '/classes/_Session?keys=createdAt&order=-createdAt&limit=1')).results[0];
const startedAt = new Date(newest ? Date.parse(newest.createdAt) + 1 : 0);
const scope = (extra = {}) => {
  const w = { ...extra };
  if (env.MODE === 'users') {
    w.user = { $in: userIds.map((objectId) => ({ __type: 'Pointer', className: '_User', objectId })) };
  }
  return encodeURIComponent(JSON.stringify(w));
};
const before = { createdAt: { $lt: { __type: 'Date', iso: startedAt.toISOString() } } };
const count = async (w) => (await call('GET', `/classes/_Session?count=1&limit=0&where=${w}`)).count;

const planned = await count(scope(before));
const line = `revoke ${planned} sessions on ${env.PARSE_APP_ID} at ${host}`;
if (planned > max) fail(2, `${planned} sessions in scope, more than MAX_SESSIONS=${max}. Narrow the scope.`);
if (env.APPROVE !== line) {
  console.log(`DRY RUN, nothing deleted. Scope: ${env.MODE}${userIds.length ? ` (${userIds.length} user IDs)` : ''}.`);
  console.log(`To apply, set APPROVE="${line}"`);
  process.exit(0);
}
let deleted = 0, batches = 0;
for (;;) {
  if (batches >= maxBatches) break;
  const { results } = await call('GET', `/classes/_Session?keys=objectId&limit=50&where=${scope(before)}`);
  if (results.length === 0) break;
  const out = await call('POST', '/batch', { requests: results.map((s) => (
    { method: 'DELETE', path: `${mount}/classes/_Session/${s.objectId}` })) });
  deleted += out.filter((r) => r.success).length;
  batches++;
  const errors = out.filter((r) => r.error);
  if (errors.length) fail(3, `INCOMPLETE: ${deleted} deleted, then ${errors.length} errors: ${errors[0].error.error}`);
}
const remaining = await count(scope(before));
const newer = await count(scope({ createdAt: { $gte: { __type: 'Date', iso: startedAt.toISOString() } } }));
const summary = `deleted ${deleted}; left from before the run: ${remaining}; created during or after the run: ${newer}`;
if (remaining > 0) fail(3, `INCOMPLETE: ${summary}. Run the dry run again and approve what is left.`);
console.log(`DONE: ${summary} (cutoff ${startedAt.toISOString()})`);
