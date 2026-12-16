#!/usr/bin/env node
// Weekly threat hunt and alert correlation (blue side of a purple-team exercise). Read-only and offline.
//
// Single guards already block, log and alert on single events. This script looks ACROSS exported security events for
// patterns no single guard can see. Input: a JSON file of rows [{ts, site, route, rule, sev, client, test}], or an
// export shaped like [{results:[...]}]. Client values must already be salted hashes; only their first 8 characters
// are ever printed. Test events (test = 1) are ignored.
//
//   node red-team-evals/purple/hunt.mjs --json red-team-evals/purple/fixtures/events.synthetic.json
//
// Hunts (each returns a list of findings; an empty list is the good answer):
//   H1 multi-rule client: one client tripped 3 or more DIFFERENT rules within one hour (recon then attack, a chain).
//   H2 distributed guessing: key or sign-in failures from 5 or more different clients within one hour (spread-out
//      guessing that stays under each client's lockout).
//   H3 spike: a rule's real count today is more than 3 times its 7-day daily average and at least 10.
//   H4 high severity without an alert: an hour with 1 to 5 real high-severity events (below the alert line) is listed
//      so a human looks at it.
//   H5 unexplained alert: every alert row in the window is listed; each needs a human explanation in the report.
import { readFileSync } from "node:fs";

// The read-only query an exporter would run (parameter ?1 = start time in ms). SELECT only.
export const HUNT_SQL = "SELECT ts, site, route, rule, sev, client, test FROM security_events WHERE ts >= ?1 AND test = 0 ORDER BY ts LIMIT 5000";
export const ALERT_SQL = "SELECT hour, high_n, rules FROM security_alerts WHERE created >= ?1 ORDER BY hour";
const GUESS_RULES = new Set(["auth.admin_fail", "auth.key_fail", "auth.login_fail", "webhook.bad_signature"]);
const hourOf = (ts) => new Date(ts).toISOString().slice(0, 13);
const short = (c) => String(c || "-").slice(0, 8);

// Rows from a connector answer ([{results:[...]}] or {results:[...]}), an API answer ({result:[{results}]}) or a plain array.
export function unwrap(x) {
  if (Array.isArray(x)) return x.flatMap((e) => (e && typeof e === "object" && Array.isArray(e.results) ? e.results : [e]));
  if (x && Array.isArray(x.results)) return x.results;
  if (x && Array.isArray(x.result)) return unwrap(x.result);
  return [];
}

export function hunt(rows, alerts = [], { now = Date.now() } = {}) {
  const real = rows.filter((r) => !r.test);
  const out = { H1: [], H2: [], H3: [], H4: [], H5: [] };
  const byClientHour = new Map(), guessHour = new Map(), highHour = new Map();
  for (const r of real) {
    const h = hourOf(r.ts);
    if (r.client) { const k = `${r.client}|${h}`; if (!byClientHour.has(k)) byClientHour.set(k, new Set()); byClientHour.get(k).add(r.rule); }
    if (GUESS_RULES.has(r.rule) && r.client) { const k = `${r.site}|${r.rule}|${h}`; if (!guessHour.has(k)) guessHour.set(k, new Set()); guessHour.get(k).add(r.client); }
    if (r.sev === "high") highHour.set(`${r.site}|${h}`, (highHour.get(`${r.site}|${h}`) || 0) + 1);
  }
  for (const [k, rules] of byClientHour) if (rules.size >= 3) { const [c, h] = k.split("|"); out.H1.push({ client: short(c), hour: h, rules: [...rules].sort() }); }
  for (const [k, clients] of guessHour) if (clients.size >= 5) { const [site, rule, h] = k.split("|"); out.H2.push({ site, rule, hour: h, clients: clients.size }); }
  const day = new Date(now).toISOString().slice(0, 10), counts = new Map();
  for (const r of real) { const d = new Date(r.ts).toISOString().slice(0, 10), k = `${r.site}|${r.rule}`; if (!counts.has(k)) counts.set(k, new Map()); const m = counts.get(k); m.set(d, (m.get(d) || 0) + 1); }
  for (const [k, m] of counts) {
    const today = m.get(day) || 0; let sum = 0;
    for (let i = 1; i <= 7; i++) sum += m.get(new Date(Date.parse(day) - i * 86400000).toISOString().slice(0, 10)) || 0;
    const avg = sum / 7; const [site, rule] = k.split("|");
    if (today >= 10 && today > 3 * avg) out.H3.push({ site, rule, today, avg7: Math.round(avg * 10) / 10 });
  }
  for (const [k, n] of highHour) if (n >= 1 && n <= 5) { const [site, h] = k.split("|"); out.H4.push({ site, hour: h, high: n }); }
  for (const a of alerts) out.H5.push({ hour: a.hour, high: a.high_n, rules: a.rules });
  return out;
}

export function summarize(h) {
  const n = Object.values(h).reduce((a, l) => a + l.length, 0);
  const lines = [
    `H1 multi-rule clients (3+ rules in an hour): ${h.H1.length ? h.H1.map((x) => `${x.client}... ${x.hour}h [${x.rules.join(", ")}]`).join("; ") : "none"}`,
    `H2 distributed guessing (5+ clients in an hour): ${h.H2.length ? h.H2.map((x) => `${x.site} ${x.rule} ${x.hour}h from ${x.clients} clients`).join("; ") : "none"}`,
    `H3 spikes (over 3x the 7-day average, 10+): ${h.H3.length ? h.H3.map((x) => `${x.site} ${x.rule} ${x.today} today vs ${x.avg7}/day`).join("; ") : "none"}`,
    `H4 high-severity hours below the alert line: ${h.H4.length ? h.H4.map((x) => `${x.site} ${x.hour}h (${x.high})`).join("; ") : "none"}`,
    `H5 alerts needing a human explanation: ${h.H5.length ? h.H5.map((x) => `${x.hour}h high ${x.high} [${x.rules}]`).join("; ") : "none"}`,
  ];
  return { total: n, lines };
}

async function main() {
  const a = process.argv.slice(2), opt = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : null; };
  if (!opt("--json")) { console.log("Usage: hunt.mjs --json <events.json>  (rows, or {rows, alerts})"); return 0; }
  const j = JSON.parse(readFileSync(opt("--json"), "utf8"));
  const data = Array.isArray(j) ? { rows: unwrap(j), alerts: [] } : { rows: unwrap(j.rows || []), alerts: unwrap(j.alerts || []) };
  const s = summarize(hunt(data.rows.filter((r) => r && r.rule), data.alerts));
  console.log(`Threat hunt over ${data.rows.length} events and ${data.alerts.length} alert rows: ${s.total} item(s) to review.`);
  for (const l of s.lines) console.log("- " + l);
  return 0;
}
if (import.meta.url === `file://${process.argv[1]}`) main().then((c) => process.exit(c), (e) => { console.error(String(e.message)); process.exit(2); });
