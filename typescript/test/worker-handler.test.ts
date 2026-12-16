import { test } from "node:test";
import assert from "node:assert/strict";
import { createHandler, validateContact, SECURITY_HEADERS } from "../src/worker-handler.ts";
import { RateLimiter } from "../src/rate-limiter.ts";

const env = { ALLOWED_ORIGINS: "https://www.example.com" };
const base = "https://api.example.com";

function post(body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(`${base}/api/contact`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "https://www.example.com", "CF-Connecting-IP": "192.0.2.10", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

const good = { name: "Test User", email: "test@example.com", message: "Hello" };

test("valid request is accepted with security and CORS headers", async () => {
  const res = await createHandler().fetch(post(good), env);
  assert.equal(res.status, 202);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) assert.equal(res.headers.get(k), v);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "https://www.example.com");
});

test("routing, method, origin and media-type checks", async () => {
  const h = createHandler();
  assert.equal((await h.fetch(new Request(`${base}/nope`), env)).status, 404);
  assert.equal((await h.fetch(new Request(`${base}/api/contact`), env)).status, 405);
  assert.equal((await h.fetch(post(good, { Origin: "https://evil.example.net" }), env)).status, 403);
  assert.equal((await h.fetch(post(good, { "Content-Type": "text/plain" }), env)).status, 415);
  assert.equal((await h.fetch(post("{not json"), env)).status, 400);
  assert.equal((await h.fetch(post({ ...good, message: "x".repeat(9000) }), env)).status, 413);
});

test("invalid fields return 422 with field codes", async () => {
  const res = await createHandler().fetch(post({ name: "", email: "nope", message: "hi", admin: true }), env);
  assert.equal(res.status, 422);
  const body = (await res.json()) as { fields: string[] };
  assert.deepEqual(body.fields.sort(), ["admin.unexpected", "email.format", "name.required"]);
});

test("rate limit returns 429 with Retry-After", async () => {
  const h = createHandler(new RateLimiter({ limit: 1, windowMs: 60_000 }));
  assert.equal((await h.fetch(post(good), env)).status, 202);
  const res = await h.fetch(post(good), env);
  assert.equal(res.status, 429);
  assert.ok(Number(res.headers.get("Retry-After")) >= 1);
});

test("validateContact rejects control characters and non-objects", () => {
  assert.equal(validateContact([]).ok, false);
  assert.equal(validateContact({ ...good, name: "a\u0007b" }).ok, false);
  assert.equal(validateContact(good).ok, true);
});
