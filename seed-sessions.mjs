// Stack: Node.js 22+ | File: seed-sessions.mjs — LAB ONLY. Creates synthetic users and sessions on a
// throwaway backend so the revocation script has something to revoke. Never run against real data.
const { PARSE_SERVER_URL, PARSE_APP_ID, USERS = '3', DEVICES = '2' } = process.env;
const base = PARSE_SERVER_URL.replace(/\/$/, '');
const h = { 'X-Parse-Application-Id': PARSE_APP_ID, 'Content-Type': 'application/json' };
async function one(i) {
  const username = `lab-user-${Date.now()}-${i}`, password = `lab-only-${Math.random().toString(36).slice(2)}`;
  const u = await (await fetch(`${base}/users`, { method: 'POST', headers: h, body: JSON.stringify({ username, password }) })).json();
  const tokens = [u.sessionToken];
  for (let d = 1; d < Number(DEVICES); d++) {
    tokens.push((await (await fetch(`${base}/login`, { method: 'POST', headers: h, body: JSON.stringify({ username, password }) })).json()).sessionToken);
  }
  return { id: u.objectId, username, password, tokens };
}
const out = [];
for (let i = 0; i < Number(USERS); i += 10) {
  out.push(...await Promise.all(Array.from({ length: Math.min(10, Number(USERS) - i) }, (_, k) => one(i + k))));
}
process.stdout.write(JSON.stringify(out));
