// A typed edge request handler in the Cloudflare Workers module style (`export default { fetch }`).
// It uses only standard Request/Response, so it also runs under Node 20+ for tests.
//
// What it shows: method and route allow-listing, a body size cap, content-type check, hand-written input
// validation with typed results, per-client rate limiting, and security headers on every response.
// The route does no real work; it is a template.

import { RateLimiter } from "./rate-limiter.ts";

export interface Env {
  /** Comma-separated origins allowed to call the API, e.g. "https://www.example.com". */
  ALLOWED_ORIGINS?: string;
}

export interface ContactInput {
  name: string;
  email: string;
  message: string;
}

export type Validation<T> = { ok: true; value: T } | { ok: false; errors: string[] };

const MAX_BODY_BYTES = 8 * 1024;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[A-Za-z]{2,24}$/;
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cache-Control": "no-store",
};

export function json(data: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...SECURITY_HEADERS, ...extra },
  });
}

function cleanString(value: unknown, field: string, max: number, errors: string[]): string {
  if (typeof value !== "string") {
    errors.push(`${field}.type`);
    return "";
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) errors.push(`${field}.required`);
  if (trimmed.length > max) errors.push(`${field}.too_long`);
  if (CONTROL_CHARS.test(trimmed)) errors.push(`${field}.control_chars`);
  return trimmed;
}

export function validateContact(body: unknown): Validation<ContactInput> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return { ok: false, errors: ["body.type"] };
  const b = body as Record<string, unknown>;
  const errors: string[] = [];
  const allowed = new Set(["name", "email", "message"]);
  for (const key of Object.keys(b)) if (!allowed.has(key)) errors.push(`${key}.unexpected`);

  const name = cleanString(b.name, "name", 120, errors);
  const email = cleanString(b.email, "email", 254, errors);
  const message = cleanString(b.message, "message", 4000, errors);
  if (email && !EMAIL.test(email)) errors.push("email.format");

  return errors.length ? { ok: false, errors } : { ok: true, value: { name, email, message } };
}

function corsHeaders(request: Request, env: Env): Record<string, string> {
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!origin || !allowed.includes(origin)) return {};
  return { "Access-Control-Allow-Origin": origin, Vary: "Origin" };
}

export function createHandler(limiter = new RateLimiter({ limit: 5, windowMs: 60_000 })) {
  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      const url = new URL(request.url);
      const cors = corsHeaders(request, env);

      if (url.pathname === "/health" && request.method === "GET") return json({ ok: true }, 200, cors);
      if (url.pathname !== "/api/contact") return json({ error: "not_found" }, 404, cors);
      if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405, { ...cors, Allow: "POST" });

      const origin = request.headers.get("Origin");
      if (origin && !cors["Access-Control-Allow-Origin"]) return json({ error: "forbidden_origin" }, 403);

      const clientKey = request.headers.get("CF-Connecting-IP") ?? "unknown";
      const decision = limiter.check(clientKey);
      if (!decision.allowed) {
        return json({ error: "rate_limited" }, 429, { ...cors, "Retry-After": String(decision.retryAfterSec) });
      }

      if (!(request.headers.get("Content-Type") ?? "").startsWith("application/json")) {
        return json({ error: "unsupported_media_type" }, 415, cors);
      }
      const declared = Number(request.headers.get("Content-Length") ?? "0");
      if (declared > MAX_BODY_BYTES) return json({ error: "payload_too_large" }, 413, cors);
      const raw = await request.text();
      if (new TextEncoder().encode(raw).byteLength > MAX_BODY_BYTES) return json({ error: "payload_too_large" }, 413, cors);

      let body: unknown;
      try {
        body = JSON.parse(raw);
      } catch {
        return json({ error: "invalid_json" }, 400, cors);
      }
      const result = validateContact(body);
      if (!result.ok) return json({ error: "invalid_input", fields: result.errors }, 422, cors);

      // Real work (queue the lead, notify a human) would go here. Echo only non-personal facts.
      return json({ ok: true, received: { messageLength: result.value.message.length } }, 202, cors);
    },
  };
}

export default createHandler();
