import { test } from 'node:test';
import assert from 'node:assert/strict';
import { backoffDelay, CircuitBreaker, CircuitOpenError, fetchWithTimeout, TimeoutError, withRetry } from './retry.mjs';

const res = (status, headers = {}) => ({ status, headers: new Headers(headers) });
const noSleep = async () => {};

test('backoff grows, is capped, and uses full jitter', () => {
  const max = () => 0.999999;
  assert.equal(backoffDelay(0, { random: max }), 199);
  assert.equal(backoffDelay(3, { random: max }), 1599);
  assert.equal(backoffDelay(10, { random: max }), 4999);
  assert.equal(backoffDelay(5, { random: () => 0 }), 0);
});

test('retries 503 then succeeds', async () => {
  const seen = [];
  const out = await withRetry(async (n) => { seen.push(n); return n < 2 ? res(503) : res(200); }, { sleep: noSleep });
  assert.equal(out.status, 200);
  assert.deepEqual(seen, [0, 1, 2]);
});

test('does not retry a 400', async () => {
  let calls = 0;
  const out = await withRetry(async () => { calls++; return res(400); }, { sleep: noSleep });
  assert.equal(out.status, 400);
  assert.equal(calls, 1);
});

test('honors Retry-After seconds', async () => {
  const delays = [];
  await withRetry(async (n) => (n === 0 ? res(429, { 'Retry-After': '2' }) : res(200)), {
    sleep: async (ms) => delays.push(ms),
  });
  assert.deepEqual(delays, [2000]);
});

test('throws the last error after the final attempt', async () => {
  await assert.rejects(withRetry(async () => { throw new TypeError('network'); }, { attempts: 2, sleep: noSleep }), TypeError);
});

test('fetchWithTimeout aborts slow calls', async () => {
  const slow = (_url, { signal }) => new Promise((_r, reject) => signal.addEventListener('abort', () => reject(new Error('aborted'))));
  await assert.rejects(fetchWithTimeout('https://api.example.com', {}, { timeoutMs: 10, fetchImpl: slow }), TimeoutError);
});

test('circuit opens after repeated failures, then half-opens after cooldown', async () => {
  let t = 0;
  const cb = new CircuitBreaker({ failureThreshold: 2, cooldownMs: 1000, now: () => t });
  assert.equal((await cb.call(async () => res(500))).status, 500);
  await cb.call(async () => res(502));
  assert.equal(cb.state, 'open');
  await assert.rejects(cb.call(async () => res(200)), CircuitOpenError);
  t = 1000;
  assert.equal(cb.state, 'half-open');
  assert.equal((await cb.call(async () => res(200))).status, 200);
  assert.equal(cb.state, 'closed');
});

test('a failed half-open trial re-opens the circuit', async () => {
  let t = 0;
  const cb = new CircuitBreaker({ failureThreshold: 1, cooldownMs: 100, now: () => t });
  await cb.call(async () => res(500));
  t = 100;
  await assert.rejects(cb.call(async () => { throw new Error('still down'); }));
  assert.equal(cb.state, 'open');
});
