// Code used inside an n8n "Code" node (Run Once for All Items) right after a webhook trigger.
// Kept as a plain module so it can be unit-tested outside n8n; the node itself contains:
//
//     const { normalizeBatch } = require('./lead-normalize.js');   // or pasted inline
//     return normalizeBatch($input.all().map((i) => i.json), { now: Date.now() });
//
// Jobs: trim and normalize fields, drop obvious junk (honeypot, disposable domains, empty messages), build an
// idempotency key so a resubmitted form does not create a second lead, mark items that need a human look,
// and route by intent. No network calls here: enrichment and CRM writes happen in later nodes.

// Throwaway-inbox domains. In production this list is loaded from a maintained source; a short sample is shown.
export const DEFAULT_DISPOSABLE = new Set(['mailinator.com', 'guerrillamail.com', '10minutemail.com', 'trashmail.com', 'yopmail.com']);
const EMAIL = /^[^\s@]{1,64}@([^\s@]{1,190}\.[A-Za-z]{2,24})$/;

const INTENTS = [
  { intent: 'support', words: ['broken', 'error', 'not working', 'refund', 'cancel', 'help with my'] },
  { intent: 'sales', words: ['quote', 'pricing', 'price', 'proposal', 'demo', 'buy', 'cost'] },
  { intent: 'partnership', words: ['partner', 'teaming', 'subcontract', 'reseller'] },
];

const collapse = (s) => String(s ?? '').replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim();

export function normalizeName(raw) {
  const s = collapse(raw).slice(0, 120);
  // Title-case only when the visitor typed all upper or all lower case; keep deliberate casing (McDonald, de la Cruz).
  if (s && (s === s.toUpperCase() || s === s.toLowerCase())) {
    return s.toLowerCase().replace(/(^|[\s'-])([a-z])/g, (_m, sep, ch) => sep + ch.toUpperCase());
  }
  return s;
}

export function normalizeEmail(raw) {
  const s = collapse(raw).toLowerCase();
  const m = EMAIL.exec(s);
  return m ? { email: s, domain: m[1] } : null;
}

/** US-style numbers to E.164 when they clearly are one; anything else is kept as digits for a human. */
export function normalizePhone(raw) {
  const digits = String(raw ?? '').replace(/\D/g, '');
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length === 11 && digits.startsWith('1')) return `+${digits}`;
  return digits.length >= 7 && digits.length <= 15 ? digits : '';
}

export function classifyIntent(message) {
  const text = message.toLowerCase();
  for (const { intent, words } of INTENTS) if (words.some((w) => text.includes(w))) return intent;
  return 'general';
}

/** FNV-1a 32-bit: deterministic, dependency-free, fine for dedupe keys (not for security). */
export function fnv1a(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

/** Same person + same message on the same day -> same key, so a double submit is caught downstream. */
export function idempotencyKey({ email, message }, now) {
  const day = new Date(now).toISOString().slice(0, 10);
  return `lead_${day}_${fnv1a(`${email}|${message.slice(0, 200).toLowerCase()}`)}`;
}

/**
 * Normalizes one submission. Returns { keep: false, reason } for junk, otherwise { keep: true, lead }.
 * `lead.review` lists reasons a person should look before any automated reply.
 */
export function normalizeLead(input, { now = Date.now(), disposable = DEFAULT_DISPOSABLE } = {}) {
  if (collapse(input.website_url)) return { keep: false, reason: 'honeypot' };

  const parsed = normalizeEmail(input.email);
  if (!parsed) return { keep: false, reason: 'bad_email' };
  if (disposable.has(parsed.domain)) return { keep: false, reason: 'disposable_email' };

  const message = collapse(input.message).slice(0, 4000);
  if (message.length < 5) return { keep: false, reason: 'empty_message' };

  const review = [];
  const links = (message.match(/https?:\/\//gi) ?? []).length;
  if (links >= 3) review.push('many_links');
  if (/\b(ignore|disregard)\b.{0,40}\b(instructions|rules)\b/i.test(message)) review.push('prompt_injection_pattern');
  if (message.length > 2000) review.push('long_message');

  const lead = {
    name: normalizeName(input.name) || 'Unknown',
    email: parsed.email,
    phone: normalizePhone(input.phone),
    company: collapse(input.company).slice(0, 120),
    message,
    intent: classifyIntent(message),
    source: collapse(input.utm_source).slice(0, 40) || 'website',
    receivedAt: new Date(now).toISOString(),
    review,
  };
  lead.idempotencyKey = idempotencyKey(lead, now);
  return { keep: true, lead };
}

/** n8n entry point: returns items in n8n's [{ json }] shape, junk dropped, in-batch duplicates removed. */
export function normalizeBatch(items, options = {}) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    const result = normalizeLead(item ?? {}, options);
    if (!result.keep) continue;
    if (seen.has(result.lead.idempotencyKey)) continue;
    seen.add(result.lead.idempotencyKey);
    out.push({ json: result.lead });
  }
  return out;
}
