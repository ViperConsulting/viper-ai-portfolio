// Run: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createAuditChain, verifyChain } from "./audit-chain.mjs";

test("audit chain: verifies, stores no payload text, and detects edits, deletions and reorders", () => {
  const log = createAuditChain();
  log.append({ actor: "reviewer-1", action: "approve", subject: "draft-17", payload: "Dear customer, your visit is confirmed.", at: "2026-12-01T10:00:00Z" });
  log.append({ actor: "reviewer-2", action: "reject", subject: "draft-18", payload: "Refund issued to card ending 4242", at: "2026-12-01T10:05:00Z" });
  log.append({ actor: "reviewer-1", action: "edit", subject: "draft-19", payload: "x", at: "2026-12-01T10:09:00Z" });
  const e = log.entries();
  assert.deepEqual(verifyChain(e), { ok: true });
  assert.ok(!JSON.stringify(e).includes("Refund issued"), "payload text is never stored");

  const edited = e.map((x) => ({ ...x })); edited[1].action = "approve";
  assert.equal(verifyChain(edited).reason, "entry was modified");
  const deleted = [e[0], e[2]];
  assert.equal(verifyChain(deleted).ok, false);
  const reordered = [e[1], e[0], e[2]];
  assert.equal(verifyChain(reordered).ok, false);
  assert.throws(() => log.append({ action: "approve" }));
});
