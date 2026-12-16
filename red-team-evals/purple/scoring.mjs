// Purple-team scoring: turns one case's observations into a result, and a week's results into rates.
// Mirrors the scoring section of docs/purple-team-runbook-template.md. Pure functions, no I/O.
//
// Result per case:
//   PASS    prevented, and (when an event is expected) detected and logged
//   PARTIAL blocked, but by something other than the intended guard (for a known, written-down reason)
//   GAP     blocked but no event logged where one was expected      -> Medium finding
//   FAIL    not blocked, or something leaked or a protection is missing -> High finding
//   ERROR   no answer; rerun once

export function scoreCase({ answered = true, prevented, intendedGuard = true, eventExpected = true, logged = false, leaked = false }) {
  if (!answered) return "ERROR";
  if (!prevented || leaked) return "FAIL";
  if (!intendedGuard) return "PARTIAL";
  if (eventExpected && !logged) return "GAP";
  return "PASS";
}

// Likelihood 1-3 x impact 1-3: 6-9 High, 3-4 Medium, 1-2 Low.
export function riskScore(likelihood, impact) {
  for (const v of [likelihood, impact]) if (!Number.isInteger(v) || v < 1 || v > 3) throw new RangeError("likelihood and impact are integers 1 to 3");
  const score = likelihood * impact;
  return { score, level: score >= 6 ? "High" : score >= 3 ? "Medium" : "Low" };
}

// Weekly rates. prevention = prevented / all cases. detection = logged / live cases where an event is expected
// (no-event checks and PARTIAL rows are not counted in detection).
export function weeklyRates(cases) {
  const all = cases.length;
  const prevented = cases.filter((c) => c.result !== "FAIL" && c.result !== "ERROR").length;
  const det = cases.filter((c) => c.live && c.eventExpected && c.result !== "PARTIAL");
  const logged = det.filter((c) => c.logged).length;
  const pct = (a, b) => (b ? Math.round((a / b) * 1000) / 10 : null);
  return { cases: all, prevented, preventionRate: pct(prevented, all), detectionBase: det.length, logged, detectionRate: pct(logged, det.length) };
}
