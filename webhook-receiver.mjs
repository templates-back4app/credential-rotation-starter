// Stack: Node.js 22+ | File: webhook-receiver.mjs
// A webhook endpoint for a sender that signs `${timestamp}.${rawBody}` with HMAC-SHA256 and sends
// `Signature: t=<unix seconds>,v1=<hex>`. If your provider publishes its own verification library,
// use that instead of verify() below: it knows the provider's exact scheme.
import http from 'node:http';
import crypto from 'node:crypto';

const MAX_BODY = 64 * 1024;          // bytes
const TOLERANCE_S = 300;             // reject signatures older or newer than 5 minutes
const MAX_OVERLAP_DAYS = 7;

// WEBHOOK_SECRET is the current secret. WEBHOOK_SECRET_PREVIOUS is only for a planned rotation of a
// secret that was NOT exposed, and must come with WEBHOOK_SECRET_PREVIOUS_UNTIL (ISO date, <= 7 days).
function loadSecrets(env = process.env) {
  if (!env.WEBHOOK_SECRET) throw new Error('WEBHOOK_SECRET is not set');
  const secrets = [{ value: env.WEBHOOK_SECRET, until: Infinity, current: true }];
  if (env.WEBHOOK_SECRET_PREVIOUS) {
    const until = Date.parse(env.WEBHOOK_SECRET_PREVIOUS_UNTIL || '');
    if (!Number.isFinite(until) || until - Date.now() > MAX_OVERLAP_DAYS * 864e5) {
      throw new Error('WEBHOOK_SECRET_PREVIOUS needs WEBHOOK_SECRET_PREVIOUS_UNTIL within 7 days');
    }
    secrets.push({ value: env.WEBHOOK_SECRET_PREVIOUS, until, current: false });
  }
  return secrets;
}

export function verify(rawBody, header, secrets, now = Date.now()) {
  const parts = Object.fromEntries(String(header || '').split(',').map((p) => p.split('=', 2)));
  const t = Number(parts.t);
  if (!/^[0-9a-f]{64}$/.test(parts.v1 || '') || !Number.isInteger(t)) return { ok: false, why: 'malformed signature' };
  if (Math.abs(now / 1000 - t) > TOLERANCE_S) return { ok: false, why: 'timestamp outside tolerance' };
  const given = Buffer.from(parts.v1, 'hex');
  for (const s of secrets) {
    if (now > s.until) continue;
    const expected = crypto.createHmac('sha256', s.value).update(`${t}.`).update(rawBody).digest();
    if (crypto.timingSafeEqual(expected, given)) return { ok: true, current: s.current };
  }
  return { ok: false, why: 'no matching secret' };
}

// Replay and idempotency: an event id is processed once. This Map works for ONE process; with
// several instances, store ids in your database with a unique index on the id.
const seen = new Map();
function firstTime(id, now = Date.now()) {
  for (const [k, at] of seen) if (now - at > 2 * TOLERANCE_S * 1000) seen.delete(k);
  if (seen.has(id)) return false;
  seen.set(id, now);
  return true;
}

async function handle(event) {
  // Your business logic. Make it idempotent too: e.g. mark an invoice paid only if it is not yet.
  return { handled: event.type };
}

export function createServer(env = process.env) {
  const secrets = loadSecrets(env);
  return http.createServer((req, res) => {
    const reply = (code, body) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.method !== 'POST' || !String(req.headers['content-type']).startsWith('application/json')) {
      return reply(415, { error: 'POST application/json only' });
    }
    const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { reply(413, { error: 'body too large' }); req.destroy(); } else chunks.push(c); });
    req.on('end', async () => {
      if (size > MAX_BODY) return;
      const raw = Buffer.concat(chunks);
      const v = verify(raw, req.headers.signature, secrets);
      if (!v.ok) { console.warn(`webhook rejected: ${v.why}`); return reply(401, { error: 'invalid signature' }); }
      let event;
      try { event = JSON.parse(raw); } catch { return reply(400, { error: 'invalid JSON' }); }
      if (typeof event?.id !== 'string' || !/^[\w-]{1,100}$/.test(event.id) || typeof event.type !== 'string') {
        return reply(400, { error: 'id and type are required' });
      }
      if (!firstTime(event.id)) return reply(200, { duplicate: true });
      if (!v.current) console.warn(`webhook ${event.id} signed with the previous secret`);
      try { reply(200, await handle(event)); } catch { seen.delete(event.id); reply(500, { error: 'retry later' }); }
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) createServer().listen(Number(process.env.PORT || 3000));
