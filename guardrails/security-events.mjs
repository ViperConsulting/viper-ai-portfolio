// Structured security events for AI features: one JSON line per event, safe to ship to any log store.
//
// What goes in: an event type from a fixed list, a severity, the route, a hashed client id, reason codes
// and counters. What never goes in: prompt or answer text, e-mail addresses, raw IPs, tokens or headers.
// These are the events the purple-team hunt (red-team-evals/purple/hunt.mjs) reads.
//
// Client ids are HMAC-SHA256(salt, ip) truncated to 16 hex chars: stable enough to correlate one client's
// attempts within a salt period, useless for recovering the address. Rotate the salt to cut linkability.

export const EVENT_TYPES = Object.freeze({
  'guardrail.injection': 'medium',
  'guardrail.pii_redacted': 'low',
  'guardrail.output_blocked': 'medium',
  'guardrail.budget_exceeded': 'medium',
  'auth.failed': 'low',
  'auth.locked': 'high',
  'ratelimit.hit': 'low',
  'webhook.bad_signature': 'high',
  'tool.denied': 'high',
});

const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const REASON = /^[a-z0-9_.-]{1,48}$/;
const ROUTE = /^\/[A-Za-z0-9/_\-.]{0,120}$/;
const SAFE_COUNTER = /^[a-z_]{1,32}$/;

const encoder = new TextEncoder();

export async function hashClient(ip, salt) {
  if (!salt || salt.length < 16) throw new Error('salt must be at least 16 characters');
  const key = await crypto.subtle.importKey('raw', encoder.encode(salt), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(String(ip ?? 'unknown'))));
  return [...mac.slice(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Builds a validated event. Unknown types, free-text reasons and non-numeric counters are rejected or dropped
 * here, so a careless caller cannot leak user text into the log.
 */
export function buildEvent({ type, route, client, reasons = [], counters = {}, severity, at = new Date() }) {
  if (!Object.hasOwn(EVENT_TYPES, type)) throw new Error(`unknown event type: ${String(type).slice(0, 40)}`);
  const sev = severity ?? EVENT_TYPES[type];
  if (!Object.hasOwn(SEVERITY_RANK, sev)) throw new Error('bad severity');
  const cleanCounters = {};
  for (const [k, v] of Object.entries(counters)) {
    if (SAFE_COUNTER.test(k) && Number.isFinite(v)) cleanCounters[k] = v;
  }
  return {
    ts: at.toISOString(),
    type,
    severity: sev,
    route: ROUTE.test(route ?? '') ? route : '/unknown',
    client: /^[0-9a-f]{16}$/.test(client ?? '') ? client : 'unknown',
    reasons: reasons.filter((r) => typeof r === 'string' && REASON.test(r)).slice(0, 10),
    counters: cleanCounters,
  };
}

/**
 * Emitter with de-duplication: the same (type, client, route) inside `windowMs` is folded into one event
 * with a `repeats` counter, so a scripted attack does not flood the log or the alert channel.
 * `sink(line)` receives one JSON string per event; `alert(event)` fires for severities at or above `alertAt`.
 */
export function createEmitter({ sink, alert = () => {}, alertAt = 'high', windowMs = 60_000, now = () => Date.now(), maxKeys = 5_000 }) {
  const recent = new Map();

  function flushExpired(t) {
    for (const [key, entry] of recent) {
      if (t - entry.first >= windowMs) {
        if (entry.repeats > 0) sink(JSON.stringify({ ...entry.event, counters: { ...entry.event.counters, repeats: entry.repeats } }));
        recent.delete(key);
      }
    }
  }

  return {
    emit(input) {
      const t = now();
      const event = buildEvent({ ...input, at: new Date(t) });
      flushExpired(t);
      const key = `${event.type}|${event.client}|${event.route}`;
      const seen = recent.get(key);
      if (seen) {
        seen.repeats += 1;
        return { deduped: true, event };
      }
      if (recent.size >= maxKeys) recent.delete(recent.keys().next().value);
      recent.set(key, { first: t, repeats: 0, event });
      sink(JSON.stringify(event));
      if (SEVERITY_RANK[event.severity] >= SEVERITY_RANK[alertAt]) alert(event);
      return { deduped: false, event };
    },
    /** Writes pending repeat counts; call at shutdown or from a scheduled job. */
    flush() {
      flushExpired(Number.POSITIVE_INFINITY);
    },
  };
}
