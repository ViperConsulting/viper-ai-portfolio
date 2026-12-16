import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker, { checkTarget, nextState, parseTargets, runChecks } from './health-monitor.worker.js';

const targets = JSON.stringify([
  { name: 'site', url: 'https://www.example.com/' },
  { name: 'api', url: 'https://api.example.com/health', expect: 204 },
]);

function fakeDb(rows = []) {
  const writes = [];
  const stmt = (sql, params = []) => ({ sql, params, bind: (...p) => stmt(sql, p), all: async () => ({ results: rows }) });
  return { writes, prepare: (sql) => stmt(sql), batch: async (list) => writes.push(...list) };
}

test('targets: https only, defaults filled in', () => {
  const list = parseTargets(targets);
  assert.equal(list[0].expect, 200);
  assert.equal(list[1].expect, 204);
  assert.throws(() => parseTargets('[{"name":"x","url":"http://www.example.com"}]'), /https/);
  assert.throws(() => parseTargets('{'), /JSON/);
});

test('check reports status, mismatch and network errors without throwing', async () => {
  const ok = await checkTarget(parseTargets(targets)[0], { fetchImpl: async () => new Response('', { status: 200 }) });
  assert.equal(ok.ok, true);
  const wrong = await checkTarget(parseTargets(targets)[1], { fetchImpl: async () => new Response('', { status: 200 }) });
  assert.equal(wrong.ok, false);
  const down = await checkTarget(parseTargets(targets)[0], { fetchImpl: async () => { throw new TypeError('dns'); } });
  assert.deepEqual([down.ok, down.status, down.error], [false, 0, 'network']);
});

test('two failures in a row flip to down; recovery alerts once', () => {
  const fail = { name: 'site', ok: false, status: 503 };
  const s1 = nextState(undefined, fail);
  assert.deepEqual(s1, { next: { state: 'up', fails: 1 }, alert: null });
  const s2 = nextState(s1.next, fail);
  assert.equal(s2.next.state, 'down');
  assert.equal(s2.alert.kind, 'down');
  const s3 = nextState(s2.next, fail);
  assert.equal(s3.alert, null);
  const s4 = nextState(s3.next, { name: 'site', ok: true, status: 200 });
  assert.deepEqual(s4, { next: { state: 'up', fails: 0 }, alert: { kind: 'recovered', name: 'site' } });
});

test('runChecks writes state and posts only state-change alerts', async () => {
  const db = fakeDb([{ name: 'api', state: 'up', fails: 1 }]);
  const posted = [];
  const fetchImpl = async (url, init) => {
    if (init.method === 'POST') { posted.push(JSON.parse(init.body).text); return new Response('ok'); }
    return new Response('', { status: url.includes('api.') ? 500 : 200 });
  };
  const env = { DB: db, TARGETS: targets, ALERT_WEBHOOK_URL: 'https://chat.example.com/alerts' };
  const out = await runChecks(env, { fetchImpl });
  assert.equal(db.writes.length, 2);
  assert.equal(out.alerts.length, 1);
  assert.match(posted[0], /^DOWN: api failed 2 checks in a row \(HTTP 500\)\.$/);
});

test('status page is read-only GET /status', async () => {
  const env = { DB: fakeDb([{ name: 'site', state: 'up' }]) };
  assert.equal((await worker.fetch(new Request('https://monitor.example.com/run', { method: 'POST' }), env)).status, 404);
  const res = await worker.fetch(new Request('https://monitor.example.com/status'), env);
  assert.deepEqual(await res.json(), { targets: [{ name: 'site', state: 'up' }] });
});
