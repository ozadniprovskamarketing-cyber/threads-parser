// Перевірка модуля 1 на імітованому Threads API (без реальних викликів до Meta).
import http from 'node:http';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

const PEOPLE = { codeA: { id: '111', username: 'anna' }, codeB: { id: '222', username: 'bob' }, codeX: { id: '333', username: 'stranger' } };
const tokenOwner = {};
let refreshCalls = 0;

const fake = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (o, s = 200) => { res.writeHead(s, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
  if (u.pathname === '/oauth/access_token') {
    let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => {
      const p = new URLSearchParams(b); const person = PEOPLE[p.get('code')];
      if (!person || p.get('client_secret') !== 'secret') return send({ error: { message: 'bad code' } }, 400);
      const t = 'short_' + person.id; tokenOwner[t] = person; send({ access_token: t, user_id: person.id });
    });
  } else if (u.pathname === '/access_token') {
    const person = tokenOwner[u.searchParams.get('access_token')];
    if (!person || u.searchParams.get('grant_type') !== 'th_exchange_token') return send({ error: { message: 'bad' } }, 400);
    const t = 'long_' + person.id; tokenOwner[t] = person; send({ access_token: t, token_type: 'bearer', expires_in: 5183944 });
  } else if (u.pathname === '/v1.0/me') {
    const person = tokenOwner[u.searchParams.get('access_token')];
    person ? send({ id: person.id, username: person.username }) : send({ error: { message: 'bad token' } }, 401);
  } else if (u.pathname === '/refresh_access_token') {
    refreshCalls++; send({ access_token: u.searchParams.get('access_token'), expires_in: 5183944 });
  } else send({}, 404);
});
await new Promise((r) => fake.listen(0, r));
const base = `http://127.0.0.1:${fake.address().port}`;

Object.assign(process.env, {
  THREADS_APP_ID: 'appid', THREADS_APP_SECRET: 'secret', THREADS_REDIRECT_URI: 'http://localhost/auth/callback',
  THREADS_AUTH_BASE: base, THREADS_GRAPH_BASE: base, SESSION_SECRET: 's3cr3t',
  TOKEN_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'), ALLOWED_USERNAMES: '@Anna, bob',
});

const { openDb } = await import('../src/db.js');
const { createApp } = await import('../src/server.js');
const { refreshDueTokens, getToken } = await import('../src/tokens.js');
const db = openDb(':memory:');
const app = await new Promise((r) => { const s = createApp(db).listen(0, () => r(s)); });
const A = `http://127.0.0.1:${app.address().port}`;

// мінімальний клієнт з cookie
function client() {
  let cookies = {};
  const jar = () => Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ');
  const absorb = (res) => (res.headers.getSetCookie?.() || []).forEach((c) => { const [kv] = c.split(';'); const i = kv.indexOf('='); cookies[kv.slice(0, i)] = kv.slice(i + 1); });
  return async (method, url, body) => {
    const res = await fetch(A + url, { method, redirect: 'manual', headers: { Cookie: jar(), ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    absorb(res);
    return res;
  };
}
async function login(c, code) {
  const r = await c('GET', '/auth/login');
  assert.equal(r.status, 302);
  const loc = new URL(r.headers.get('location'));
  assert.equal(loc.searchParams.get('client_id'), 'appid');
  assert.equal(loc.searchParams.get('response_type'), 'code');
  return c('GET', `/auth/callback?code=${code}&state=${loc.searchParams.get('state')}`);
}

const a = client(), b = client(), x = client();

// 1. Вхід двох людей
assert.equal((await login(a, 'codeA')).headers.get('location'), '/');
assert.equal((await login(b, 'codeB')).headers.get('location'), '/');
assert.equal((await (await a('GET', '/api/me')).json()).user.username, 'anna');
console.log('ok 1: вхід через Threads (2 користувачі)');

// 2. Користувач не зі списку відхиляється, сесії немає, в БД не з'являється
const rx = await login(x, 'codeX');
assert.match(decodeURIComponent(rx.headers.get('location')), /немає в списку/);
assert.equal((await x('GET', '/api/me')).status, 401);
assert.equal(db.prepare('SELECT COUNT(*) c FROM users').get().c, 2);
console.log('ok 2: користувача поза списком не пустило');

// 3. Невірний state (CSRF)
const bad = await a('GET', '/auth/callback?code=codeA&state=wrong');
assert.match(decodeURIComponent(bad.headers.get('location')), /Недійсний стан/);
console.log('ok 3: перевірка state');

// 4. Токен зашифрований у БД і розшифровується лише через getToken
const row = db.prepare('SELECT access_token_enc FROM tokens WHERE user_id = 1').get();
assert.ok(!row.access_token_enc.includes('long_111'));
assert.equal(getToken(db, 1), 'long_111');
console.log('ok 4: токен зашифровано');

// 5. Налаштування ізольовані між людьми
await a('POST', '/api/queries', { text: 'потрібен SMM' });
await a('POST', '/api/queries', { text: '#маркетинг', kind: 'TAG' });
await b('POST', '/api/queries', { text: 'seo аудит' });
const qa = await (await a('GET', '/api/queries')).json();
const qb = await (await b('GET', '/api/queries')).json();
assert.deepEqual(qa.map((q) => q.text), ['потрібен SMM', 'маркетинг']);
assert.deepEqual(qb.map((q) => q.text), ['seo аудит']);
assert.equal((await a('POST', '/api/queries', { text: 'потрібен SMM' })).status, 409);
// B не може змінити/видалити запит A
assert.equal((await b('PATCH', `/api/queries/${qa[0].id}`, { active: false })).status, 404);
assert.equal((await b('DELETE', `/api/queries/${qa[0].id}`)).status, 404);
// A може вимкнути і видалити свій
assert.equal((await a('PATCH', `/api/queries/${qa[0].id}`, { active: false })).status, 200);
assert.equal((await a('DELETE', `/api/queries/${qa[1].id}`)).status, 200);
console.log('ok 5: запити окремі для кожного');

await a('PUT', '/api/settings', { negative_words: 'вакансія, безкоштовно\nвакансія', tone_of_voice: 'Дружньо', runs_per_day: 4 });
const sa = await (await a('GET', '/api/settings')).json();
const sb = await (await b('GET', '/api/settings')).json();
assert.deepEqual(sa.negative_words, ['вакансія', 'безкоштовно']);
assert.equal(sa.runs_per_day, 4);
assert.deepEqual(sb.negative_words, []);
assert.equal((await a('PUT', '/api/settings', { runs_per_day: 99 })).status, 400);
console.log('ok 6: мінус-слова й стиль окремі для кожного');

// 7. Без входу і без JSON API закрите
assert.equal((await x('GET', '/api/queries')).status, 401);
const nj = await fetch(A + '/api/queries', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' });
assert.equal(nj.status, 415);
console.log('ok 7: API захищене');

// 8. Оновлення токенів: свіжі не чіпає, ті, що спливають, оновлює, прострочені позначає
const soon = new Date(Date.now() + 3 * 86400000).toISOString();
db.prepare('UPDATE tokens SET expires_at = ? WHERE user_id = 1').run(soon);
db.prepare('UPDATE tokens SET expires_at = ? WHERE user_id = 2').run(new Date(Date.now() - 1000).toISOString());
const r = await refreshDueTokens(db, { log: { error() {} } });
assert.deepEqual(r, { refreshed: 1, failed: 0, expired: 1 });
assert.equal(refreshCalls, 1);
assert.equal(db.prepare('SELECT status FROM tokens WHERE user_id = 2').get().status, 'expired');
assert.equal(getToken(db, 2), null);
assert.ok(Date.parse(db.prepare('SELECT expires_at FROM tokens WHERE user_id = 1').get().expires_at) > Date.now() + 50 * 86400000);
console.log('ok 8: оновлення та завершення терміну токенів');

app.close(); fake.close();
console.log('\nУсі перевірки пройдено');
