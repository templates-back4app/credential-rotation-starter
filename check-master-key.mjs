// Stack: Node.js 22+ | Parse Server 7.x REST API | File: check-master-key.mjs
// Run at the start of every job that uses the master key. Exit 0: key accepted.
// Exit 1: key rejected. Exit 2: wrong target or server unreachable. The job must stop on 1 or 2.
const { PARSE_SERVER_URL, PARSE_APP_ID, PARSE_MASTER_KEY, EXPECT_HOST } = process.env;
if (!PARSE_SERVER_URL || !PARSE_APP_ID || !PARSE_MASTER_KEY || !EXPECT_HOST) {
  console.error('Set PARSE_SERVER_URL, PARSE_APP_ID, PARSE_MASTER_KEY and EXPECT_HOST.');
  process.exit(2);
}
const url = new URL(PARSE_SERVER_URL.replace(/\/$/, '') + '/schemas');
if (url.host !== EXPECT_HOST) {
  console.error(`wrong target: ${url.host}, expected ${EXPECT_HOST}`);
  process.exit(2);
}
let res;
try {
  res = await fetch(url, {
    headers: { 'X-Parse-Application-Id': PARSE_APP_ID, 'X-Parse-Master-Key': PARSE_MASTER_KEY },
    signal: AbortSignal.timeout(10000),
  });
} catch (err) {
  console.error(`could not reach ${url.host} (${err.cause?.code || err.name}): key not checked`);
  process.exit(2);
}
if (res.status === 401 || res.status === 403) {
  console.error(`master key rejected by ${url.host} (${res.status})`);
  process.exit(1);
}
if (res.status !== 200) {
  console.error(`unexpected ${res.status} from ${url.host}: key not checked`);
  process.exit(2);
}
console.log(`master key accepted by ${url.host} for app ${PARSE_APP_ID}`);
