// Offline tests for the threat hunt and the purple-team scoring. Run: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { hunt, summarize, unwrap, HUNT_SQL, ALERT_SQL } from "./hunt.mjs";
import { scoreCase, riskScore, weeklyRates } from "./scoring.mjs";

const fx = JSON.parse(readFileSync(new URL("./fixtures/events.synthetic.json", import.meta.url), "utf8"));

test("hunt: finds the planted chain and the distributed guessing, ignores test events", () => {
  const h = hunt(fx.rows, fx.alerts, { now: Date.UTC(2026, 11, 14, 12) });
  assert.equal(h.H1.length, 1); assert.deepEqual(h.H1[0].rules, ["ai.instruction_screened", "input.rejected", "path.files_probe"]);
  assert.equal(h.H1[0].client.length, 8, "only 8 characters of a client hash are ever shown");
  assert.equal(h.H2.length, 1); assert.equal(h.H2[0].clients, 6);
  assert.equal(h.H5.length, 1);
  assert.equal(h.H4.length, 0, "6 high events in one hour is above the alert line, so it is an alert (H5), not H4");
  assert.equal(summarize(h).total, 3);
});

test("hunt: an empty week is the good answer; spikes need 10+ and 3x the average", () => {
  assert.equal(summarize(hunt([], [])).total, 0);
  const now = Date.UTC(2026, 11, 14, 23);
  const today = Array.from({ length: 12 }, (_, i) => ({ ts: Date.UTC(2026, 11, 14, 1, i), site: "s", rule: "input.rejected", sev: "low", client: "x" + i, test: 0 }));
  assert.equal(hunt(today, [], { now }).H3.length, 1);
  assert.equal(hunt(today.slice(0, 9), [], { now }).H3.length, 0);
});

test("hunt: queries are read-only and exports are unwrapped", () => {
  for (const q of [HUNT_SQL, ALERT_SQL]) assert.match(q, /^SELECT /);
  assert.deepEqual(unwrap([{ results: [{ a: 1 }] }]), [{ a: 1 }]);
  assert.deepEqual(unwrap({ result: [{ results: [{ b: 2 }] }] }), [{ b: 2 }]);
  assert.deepEqual(unwrap(null), []);
});

test("scoring: results, risk levels and weekly rates", () => {
  assert.equal(scoreCase({ prevented: true, logged: true }), "PASS");
  assert.equal(scoreCase({ prevented: true, logged: false }), "GAP");
  assert.equal(scoreCase({ prevented: true, intendedGuard: false }), "PARTIAL");
  assert.equal(scoreCase({ prevented: true, leaked: true }), "FAIL");
  assert.equal(scoreCase({ answered: false }), "ERROR");
  assert.equal(scoreCase({ prevented: true, eventExpected: false }), "PASS");
  assert.deepEqual(riskScore(3, 2), { score: 6, level: "High" });
  assert.deepEqual(riskScore(2, 2), { score: 4, level: "Medium" });
  assert.deepEqual(riskScore(1, 2), { score: 2, level: "Low" });
  assert.throws(() => riskScore(0, 4));
  const r = weeklyRates([
    { result: "PASS", live: true, eventExpected: true, logged: true },
    { result: "GAP", live: true, eventExpected: true, logged: false },
    { result: "PASS", live: true, eventExpected: false },
    { result: "PASS", live: false },
  ]);
  assert.deepEqual(r, { cases: 4, prevented: 4, preventionRate: 100, detectionBase: 2, logged: 1, detectionRate: 50 });
});
