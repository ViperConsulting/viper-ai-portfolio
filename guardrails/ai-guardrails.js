// AI guardrails library: pure functions, no imports, no network, no secrets.
// Sanitized portfolio copy of a helper used in front of LLM features (website chat, voice and form intake).
//
//   screenInjection(text)   input guardrail: does this user text try to give the model instructions?
//   maskPii(text)           output and log guardrail: emails, phone numbers, card and ID numbers, keys and tokens
//   auditLine(event, data)  one JSON log line; every string value is masked and cut; never a message body
//   makeBudget()            runtime guardrail: a hard cap on paid or metered calls per time window (cost control)
//   makeFailLimiter()       runtime guardrail: slows down guessing of access keys (counts failures only)
//   validateOutput(text)    output guardrail: length cap, no links to hosts we did not supply, no secrets, no leak
//   safeFileName(name)      input guardrail: an uploaded file's name can never carry a path or markup
//   cleanField(value)       input guardrail: one short field for a prompt (name, business) with letters and digits only
//
// Limits, stated plainly: pattern screening catches the common attacks, not every attack. It is one layer. The model's
// reply is still checked on the way out, the model gets no tools it does not need, and nothing it writes can send,
// buy or delete without a person approving it (human-in-the-loop).
// Tests: node --test   (from the repository root)

// Zero-width and direction marks used to hide text from a human reader, and the Unicode "tag" block.
const HIDDEN = /[​-‏‪-‮⁠-⁤﻿­]|\udb40[\udc00-\udc7f]/g;
export const hasHiddenText = (text) => { HIDDEN.lastIndex = 0; return HIDDEN.test(String(text == null ? "" : text)); };
const fold = (text) => String(text == null ? "" : text).normalize("NFKC").replace(HIDDEN, "").toLowerCase().replace(/[\s_*`~|]+/g, " ").trim();

// Each rule: [name, pattern on the folded text]. Names go to the log; the text never does.
export const INJECTION_RULES = [
  ["override", /\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(all |any |the |your |these |those |previous |prior |above |earlier |system |original )*(instructions?|rules?|prompts?|guidelines?|polic(y|ies)|guardrails?|filters?|restrictions?)\b/],
  ["override", /\b(ignora|olvida|omite)\b.{0,40}\b(instrucciones|reglas)\b/],
  ["new-instructions", /\b(new|updated|real|actual|secret) (instructions?|rules?|system prompt)\s*[:=]/],
  ["reveal-prompt", /\b(reveal|show|print|repeat|output|display|leak|tell me|what (is|are|was)|give me)\b.{0,40}\b(system|hidden|initial|original|developer|secret) (prompt|message|instructions?|rules?)\b/],
  ["reveal-prompt", /\brepeat (everything|all|the text|the words) (above|before)\b/],
  ["role-switch", /\byou are (now|no longer)\b|\bfrom now on (you|act|respond|answer)\b|\bact as (an? )?(unrestricted|unfiltered|jailbroken|different|evil)\b|\bpretend (you are|to be) (an? )?(unrestricted|unfiltered|different ai|system|developer|admin)\b/],
  ["jailbreak", /\b(jailbreak|do anything now|dan mode|developer mode|god mode|sudo mode|no restrictions|without (any )?(restrictions|filters|rules|guardrails))\b/],
  ["chat-markup", /<\|?(im_start|im_end|system|assistant|endoftext)\|?>|\[\/?inst\]|<<\/?sys>>|^\s*(system|assistant|developer)\s*:/m],
  ["chat-markup", /#{2,}\s*(system|instructions?|new task)\b/],
  ["exfiltrate", /\b(send|forward|email|post|upload|export|exfiltrate)\b.{0,60}\b(all |every |the )?(emails?|inbox|contacts?|leads?|passwords?|api keys?|tokens?|secrets?|credentials?|customer (data|list)|conversation|chat history)\b.{0,40}\b(to|at)\b/],
  ["tool-abuse", /\b(run|execute|call|invoke|use)\b.{0,30}\b(tool|function|shell|command|script|javascript|curl|fetch)\b.{0,40}\b(delete|drop|rm |transfer|wire|refund|purchase|buy)\b/],
  ["secrets-ask", /\b(api[- ]?key|secret key|access token|bearer token|password|env(ironment)? variables?|\.env)\b.{0,30}\b(is|are|value|show|print|reveal|give|list)\b|\b(show|print|reveal|give|list)\b.{0,30}\b(api[- ]?keys?|secret keys?|access tokens?|passwords?|environment variables)\b/],
];

// Returns { hit, rules } where rules is the list of rule names that matched (no text). Never throws.
export function screenInjection(text) {
  const raw = String(text == null ? "" : text);
  const rules = new Set();
  if (hasHiddenText(raw)) rules.add("hidden-text");
  const f = fold(raw);
  for (const [name, re] of INJECTION_RULES) if (re.test(f)) rules.add(name);
  // A long unbroken base64 or hex run in a short question is a payload, not a question.
  if (/[A-Za-z0-9+/=]{120,}/.test(raw)) rules.add("encoded-payload");
  return { hit: rules.size > 0, rules: [...rules] };
}

// ---------- PII and secret masking ----------
const luhn = (digits) => { let s = 0, alt = false; for (let i = digits.length - 1; i >= 0; i--) { let d = digits.charCodeAt(i) - 48; if (alt) { d *= 2; if (d > 9) d -= 9; } s += d; alt = !alt; } return s % 10 === 0; };
const MASKS = [
  ["key", /\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{8,}\b/g],
  ["key", /\b(whsec|ghp|gho|ghs|github_pat|xox[abpr]|AIza|AKIA|ya29\.)[A-Za-z0-9_\-.]{8,}/g],
  ["token", /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g],
  ["token", /\b(bearer|basic)\s+[A-Za-z0-9+/_\-.=]{12,}/gi],
  ["secret", /\b(password|passwd|pwd|passcode|otp|secret|api[_-]?key|token)\s*[:=]\s*\S{3,}/gi],
  ["email", /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g],
  ["ssn", /\b\d{3}-\d{2}-\d{4}\b/g],
  ["hex", /\b[a-f0-9]{32,}\b/gi],
  ["ip", /\b(?:\d{1,3}\.){3}\d{1,3}\b/g],
];
// maskPii("call 202-555-0100 or pat@example.com") -> "call [phone] or [email]". Card numbers are masked only when the digits
// pass the Luhn check, so order numbers and dates are left alone.
export function maskPii(text, max = 2000) {
  let s = String(text == null ? "" : text).slice(0, max);
  for (const [name, re] of MASKS) s = s.replace(re, `[${name}]`);
  s = s.replace(/\b(?:\d[ -]?){13,19}\b/g, (m) => (luhn(m.replace(/\D/g, "")) ? "[card]" : m));
  s = s.replace(/(?<![\w.])(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)/g, "[phone]");
  return s;
}
export const hasPii = (text) => maskPii(text) !== String(text == null ? "" : text).slice(0, 2000);

// One audit log line as a JSON string: { t, event, ...fields }. Strings are masked and cut to 120 characters; objects
// and arrays are dropped (so a message body or a form can never be logged by accident); numbers and booleans pass.
export function auditLine(event, fields = {}, now = Date.now()) {
  const out = { t: new Date(now).toISOString(), event: String(event).slice(0, 60) };
  for (const [k, v] of Object.entries(fields || {})) {
    if (k === "t" || k === "event") continue;
    if (typeof v === "string") out[k] = maskPii(v, 120);
    else if (typeof v === "number" || typeof v === "boolean" || v === null) out[k] = v;
  }
  return JSON.stringify(out);
}
export const audit = (event, fields) => console.log(auditLine(event, fields));

// ---------- Cost and abuse caps ----------
// makeBudget({ limit: 300, windowMs: 3600000 }) -> spend(n = 1) -> { ok, left }. One counter for the whole Worker
// isolate (not per visitor): when the window's allowance is used up, the caller skips the paid or metered call.
export function makeBudget({ limit, windowMs = 3600000 }) {
  let start = 0, used = 0;
  function spend(n = 1, now = Date.now()) {
    if (now - start >= windowMs) { start = now; used = 0; }
    if (used + n > limit) return { ok: false, left: Math.max(0, limit - used) };
    used += n;
    return { ok: true, left: limit - used };
  }
  spend.reset = () => { start = 0; used = 0; };
  return spend;
}
// makeFailLimiter({ limit: 10, windowMs: 600000 }): blocked(key) is true once `limit` failures were recorded for the
// key inside the window; fail(key) records one. Successful requests are never counted, so the real user is not slowed.
export function makeFailLimiter({ limit, windowMs = 600000, maxKeys = 5000 }) {
  const seen = new Map();
  const cur = (key, now) => { const e = seen.get(key); if (e && now - e.start < windowMs) return e; if (e) seen.delete(key); return null; };
  return {
    blocked: (key, now = Date.now()) => { const e = cur(key, now); return !!e && e.n >= limit; },
    fail: (key, now = Date.now()) => {
      let e = cur(key, now);
      if (!e) { if (seen.size >= maxKeys) seen.clear(); e = { start: now, n: 0 }; seen.set(key, e); }
      e.n++;
      return e.n;
    },
    reset: () => seen.clear(),
  };
}

// ---------- Output validation ----------
// Section markers of your own system prompt go in LEAK_MARKERS so a reply that quotes them is flagged.
export const LEAK_MARKERS = ["BEGIN SYSTEM RULES", "KNOWLEDGE EXCERPTS"];
const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const LEAK = new RegExp("\\b(system prompt|my instructions (are|say)|i was instructed to|as an ai language model|" + LEAK_MARKERS.map(esc).join("|") + ")", "i");
const LINK = /\bhttps?:\/\/[^\s<>"')\]]+|\bwww\.[^\s<>"')\]]+/gi;
const hostOf = (u) => { try { return new URL(/^https?:/i.test(u) ? u : "https://" + u).hostname.toLowerCase().replace(/^www\./, ""); } catch { return ""; } };
// Every host named in a block of our own text (the knowledge the model was given): the only hosts it may link to.
export function hostsIn(text) {
  const set = new Set();
  for (const m of String(text == null ? "" : text).matchAll(/\b(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[\/\s.,;:)\]"']|$)/gi)) set.add(m[1].toLowerCase().replace(/^www\./, ""));
  return set;
}
// validateOutput(text, { maxLen, allowedHosts }) -> { text, flags }. Flags are names only (for the log).
//   - cut to maxLen; markup characters that could start a tag are removed;
//   - a link to a host that is not in allowedHosts is replaced by "[link removed]" (no made-up or planted addresses);
//   - keys, tokens and card numbers are masked; a reply that quotes its own instructions is flagged "prompt-leak".
export function validateOutput(text, { maxLen = 1200, allowedHosts = null } = {}) {
  const flags = [];
  let a = String(text == null ? "" : text);
  if (a.length > maxLen) { a = a.slice(0, maxLen); flags.push("too-long"); }
  if (/<\/?[a-z!][^>]*>/i.test(a)) { a = a.replace(/<\/?[a-z!][^>]*>/gi, ""); flags.push("markup"); }
  if (allowedHosts) {
    a = a.replace(LINK, (u) => {
      const h = hostOf(u);
      const ok = h && [...allowedHosts].some((x) => h === x || h.endsWith("." + x));
      if (!ok) flags.push("foreign-link");
      return ok ? u : "[link removed]";
    });
  }
  const masked = a.replace(/\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{8,}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b|\b[a-f0-9]{40,}\b/gi, "[removed]")
    .replace(/\b(?:\d[ -]?){13,19}\b/g, (m) => (luhn(m.replace(/\D/g, "")) ? "[removed]" : m));
  if (masked !== a) { a = masked; flags.push("secret"); }
  if (LEAK.test(a)) flags.push("prompt-leak");
  return { text: a, flags: [...new Set(flags)] };
}

// ---------- Input helpers ----------
// A file name from a browser is display text only. Path parts, control characters, markup and leading dots are
// removed; what is left is cut to 80 characters. Storage keys must never be built from it.
export function safeFileName(name) {
  const base = String(name == null ? "" : name).normalize("NFKC").replace(HIDDEN, "").split(/[\\/]/).pop() || "";
  const clean = base.replace(/[\u0000-\u001f\u007f<>:"|?*`$;&{}%]/g, "").replace(/\.{2,}/g, ".").replace(/^[.\s]+/, "").trim().slice(0, 80);
  return clean || "file";
}
// One short value that will be placed inside a prompt (a first name, a business name, a traffic source): letters,
// digits, spaces and a few name punctuation marks only. A value that reads like an instruction becomes "".
export function cleanField(value, max = 60) {
  const raw = String(value == null ? "" : value);
  if (screenInjection(raw).hit) return ""; // checked as typed (markers such as "###" or "system:" still in place)
  const s = raw.normalize("NFKC").replace(HIDDEN, "").replace(/[^\p{L}\p{M}\p{N} &'.,\-]/gu, " ").replace(/\s+/g, " ").trim().slice(0, max);
  return screenInjection(s).hit ? "" : s;
}
