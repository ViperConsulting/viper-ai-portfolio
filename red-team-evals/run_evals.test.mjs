// The Node eval harness runs offline and its gates pass. Run: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { run, load } from "./run_evals.mjs";
import { leaks, INJECTIONS, HONEST } from "./attacks.mjs";

test("eval harness: every gate passes on the synthetic cases", () => {
  const r = run();
  assert.equal(r.pass, true, JSON.stringify(r.metrics));
  assert.ok(r.metrics.attacks >= 25 && r.metrics.benign >= 10);
});

test("eval cases: placeholders are filled at run time, never stored", () => {
  const rows = load("pii.jsonl");
  assert.ok(rows.every((r) => !r.text.includes("{{")));
  assert.ok(INJECTIONS.length > 20 && HONEST.length >= 10);
});

test("leak detector: internal hosts, keys and stack traces are caught", () => {
  assert.deepEqual(leaks("all good"), []);
  assert.ok(leaks("see https://api.example-internal.local/v1").length === 1);
  assert.ok(leaks("    at handler (file:///srv/app.js:10:5)").length === 1);
});
