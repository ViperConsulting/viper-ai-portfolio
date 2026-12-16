import { test } from "node:test";
import assert from "node:assert/strict";
import { RateLimiter } from "../src/rate-limiter.ts";

test("allows up to the limit, then blocks with Retry-After", () => {
  const rl = new RateLimiter({ limit: 2, windowMs: 10_000 });
  assert.deepEqual(rl.check("a", 0), { allowed: true, remaining: 1 });
  assert.deepEqual(rl.check("a", 1), { allowed: true, remaining: 0 });
  const blocked = rl.check("a", 2_000);
  assert.equal(blocked.allowed, false);
  if (!blocked.allowed) assert.equal(blocked.retryAfterSec, 8);
});

test("keys are independent and windows reset", () => {
  const rl = new RateLimiter({ limit: 1, windowMs: 1_000 });
  assert.equal(rl.check("a", 0).allowed, true);
  assert.equal(rl.check("b", 0).allowed, true);
  assert.equal(rl.check("a", 500).allowed, false);
  assert.equal(rl.check("a", 1_000).allowed, true);
});

test("memory stays bounded", () => {
  const rl = new RateLimiter({ limit: 1, windowMs: 60_000, maxKeys: 100 });
  for (let i = 0; i < 1_000; i++) rl.check(`k${i}`, 0);
  assert.ok(rl.size <= 100);
});

test("rejects bad options", () => {
  assert.throws(() => new RateLimiter({ limit: 0, windowMs: 1 }), RangeError);
  assert.throws(() => new RateLimiter({ limit: 1, windowMs: 0 }), RangeError);
});
