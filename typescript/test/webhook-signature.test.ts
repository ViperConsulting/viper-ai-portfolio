import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSignatureHeader, signWebhook, timingSafeEqualHex, verifyWebhookSignature } from "../src/webhook-signature.ts";

const secret = ["synthetic", "test", "key"].join("-"); // built at runtime; not a real secret
const body = JSON.stringify({ id: "evt_test_0001", type: "demo.created" });
const t = 1_700_000_000;

test("accepts a valid signature inside the window", async () => {
  const header = await signWebhook(body, secret, t);
  assert.deepEqual(await verifyWebhookSignature(body, header, { secret, nowSec: t + 10 }), { ok: true, timestamp: t });
});

test("rejects a tampered body, wrong secret, stale timestamp", async () => {
  const header = await signWebhook(body, secret, t);
  assert.deepEqual(await verifyWebhookSignature(body + " ", header, { secret, nowSec: t }), { ok: false, reason: "bad_signature" });
  assert.deepEqual(await verifyWebhookSignature(body, header, { secret: "other", nowSec: t }), { ok: false, reason: "bad_signature" });
  assert.deepEqual(await verifyWebhookSignature(body, header, { secret, nowSec: t + 301 }), { ok: false, reason: "stale_timestamp" });
});

test("accepts either signature during secret rotation", async () => {
  const good = (await signWebhook(body, secret, t)).split("v1=")[1];
  const header = `t=${t},v1=${"0".repeat(64)},v1=${good}`;
  assert.equal((await verifyWebhookSignature(body, header, { secret, nowSec: t })).ok, true);
});

test("rejects missing and malformed headers", async () => {
  assert.deepEqual(await verifyWebhookSignature(body, null, { secret }), { ok: false, reason: "missing_header" });
  for (const h of ["garbage", "t=abc,v1=00", `t=${t}`, `v1=${"a".repeat(64)}`]) {
    assert.equal(parseSignatureHeader(h), null, h);
  }
});

test("constant-time compare handles unequal lengths", () => {
  assert.equal(timingSafeEqualHex("abcd", "abcd"), true);
  assert.equal(timingSafeEqualHex("abcd", "abce"), false);
  assert.equal(timingSafeEqualHex("abcd", "abcdef"), false);
});
