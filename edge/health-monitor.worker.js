// Uptime monitor as a Cloudflare Worker on a cron trigger.
//
// Every run it checks a list of endpoints in parallel (timeout per check), compares each result with the
// last stored state, and sends one alert per CHANGE (up -> down, down -> up), not one per failed run.
// A site must fail twice in a row before it counts as down, so a single network blip does not page anyone.
//
// Bindings (wrangler.toml):  DB (D1), ALERT_WEBHOOK_URL (secret), TARGETS (JSON list of {name, url, expect})
// The `fetch` handler only serves a read-only JSON status page; it never triggers checks.

import { fetchWithTimeout } from './retry.mjs';

const FAILS_TO_DOWN = 2;

/** Parses and validates the TARGETS variable. Only https URLs are accepted. */
export function parseTargets(raw) {
  let list;
  try {
    list = JSON.parse(raw ?? '[]');
  } catch {
    throw new Error('TARGETS is not valid JSON');
  }
  if (!Array.isArray(list)) throw new Error('TARGETS must be a JSON array');
  return list.map((t, i) => {
    if (!t || typeof t.name !== 'string' || typeof t.url !== 'string') throw new Error(`TARGETS[${i}] needs name and url`);
    const url = new URL(t.url);
    if (url.protocol !== 'https:') throw new Error(`TARGETS[${i}] must use https`);
    return { name: t.name.slice(0, 60), url: url.toString(), expect: Number(t.expect ?? 200), timeoutMs: Number(t.timeoutMs ?? 8000) };
  });
}

/** One check: status code, latency, and whether it matched the expected status. Never throws. */
export async function checkTarget(target, { fetchImpl = fetch, now = () => Date.now() } = {}) {
  const started = now();
  try {
    const res = await fetchWithTimeout(target.url, { method: 'GET', redirect: 'manual', headers: { 'User-Agent': 'uptime-check/1.0' } }, {
      timeoutMs: target.timeoutMs,
      fetchImpl,
    });
    return { name: target.name, ok: res.status === target.expect, status: res.status, ms: now() - started };
  } catch (err) {
    return { name: target.name, ok: false, status: 0, ms: now() - started, error: err.name === 'TimeoutError' ? 'timeout' : 'network' };
  }
}

/**
 * Pure state transition. `prev` is { state: 'up'|'down', fails } or undefined for a new target.
 * Returns the next state and, when it changed, the alert to send.
 */
export function nextState(prev, result) {
  const before = prev ?? { state: 'up', fails: 0 };
  if (result.ok) {
    const next = { state: 'up', fails: 0 };
    return { next, alert: before.state === 'down' ? { kind: 'recovered', name: result.name } : null };
  }
  const fails = before.fails + 1;
  const state = fails >= FAILS_TO_DOWN ? 'down' : before.state;
  const alert = state === 'down' && before.state !== 'down' ? { kind: 'down', name: result.name, status: result.status, error: result.error } : null;
  return { next: { state, fails }, alert };
}

function alertText(alert) {
  if (alert.kind === 'recovered') return `RECOVERED: ${alert.name} is answering again.`;
  const why = alert.error ? alert.error : `HTTP ${alert.status}`;
  return `DOWN: ${alert.name} failed ${FAILS_TO_DOWN} checks in a row (${why}).`;
}

export async function runChecks(env, { fetchImpl = fetch, now = () => Date.now() } = {}) {
  const targets = parseTargets(env.TARGETS);
  const results = await Promise.all(targets.map((t) => checkTarget(t, { fetchImpl, now })));

  const { results: rows = [] } = await env.DB.prepare('SELECT name, state, fails FROM monitor_state').all();
  const previous = new Map(rows.map((r) => [r.name, { state: r.state, fails: r.fails }]));

  const writes = [];
  const alerts = [];
  const checkedAt = new Date(now()).toISOString();
  for (const result of results) {
    const { next, alert } = nextState(previous.get(result.name), result);
    writes.push(
      env.DB.prepare(
        'INSERT INTO monitor_state (name, state, fails, last_status, last_ms, checked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ' +
          'ON CONFLICT(name) DO UPDATE SET state = ?2, fails = ?3, last_status = ?4, last_ms = ?5, checked_at = ?6',
      ).bind(result.name, next.state, next.fails, result.status, result.ms, checkedAt),
    );
    if (alert) alerts.push(alert);
  }
  if (writes.length) await env.DB.batch(writes);

  // Alerts go to a chat webhook. A failed alert is logged, not retried forever; the next state change alerts again.
  for (const alert of alerts) {
    try {
      await fetchWithTimeout(env.ALERT_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: alertText(alert) }),
      }, { timeoutMs: 5000, fetchImpl });
    } catch (err) {
      console.log(JSON.stringify({ event: 'alert_failed', target: alert.name, error: err.name }));
    }
  }
  return { results, alerts };
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runChecks(env));
  },

  async fetch(request, env) {
    if (request.method !== 'GET' || new URL(request.url).pathname !== '/status') {
      return new Response('Not found', { status: 404 });
    }
    const { results = [] } = await env.DB.prepare('SELECT name, state, last_status, last_ms, checked_at FROM monitor_state ORDER BY name').all();
    return new Response(JSON.stringify({ targets: results }), {
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' },
    });
  },
};
