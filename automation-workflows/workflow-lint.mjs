// Static checks for exported n8n-style workflow JSON, run in CI before a workflow is imported anywhere.
//   node automation-workflows/workflow-lint.mjs <file.json>   exit 1 on any problem
import { readFileSync } from "node:fs";

export function lintWorkflow(wf) {
  const problems = [];
  const names = new Set((wf.nodes || []).map((n) => n.name));
  const reached = new Set();
  for (const [from, c] of Object.entries(wf.connections || {})) {
    if (!names.has(from)) problems.push(`connection from unknown node "${from}"`);
    for (const branch of c.main || []) for (const link of branch || []) { if (!names.has(link.node)) problems.push(`connection to unknown node "${link.node}"`); reached.add(link.node); }
  }
  const triggers = (wf.nodes || []).filter((n) => /\.webhook$|trigger$/i.test(n.type));
  if (!triggers.length) problems.push("no trigger node");
  for (const n of wf.nodes || []) {
    if (!triggers.includes(n) && !reached.has(n.name)) problems.push(`node "${n.name}" is never reached`);
    if (/\.webhook$/i.test(n.type) && (n.parameters?.authentication || "none") === "none") problems.push(`webhook "${n.name}" has no authentication`);
    const url = n.parameters?.url;
    if (url && !/^=\{\{\s*\$env\.[A-Z0-9_]+\s*\}\}$/.test(url)) problems.push(`node "${n.name}" hard-codes a URL; use an environment variable`);
    for (const cred of Object.values(n.credentials || {})) if (Object.keys(cred).some((k) => k !== "name" && k !== "id")) problems.push(`node "${n.name}" embeds credential data`);
  }
  const text = JSON.stringify(wf);
  if (/(sk|rk)_live_|whsec_|eyJ[A-Za-z0-9_-]{10,}\.|AKIA[0-9A-Z]{12}|-----BEGIN [A-Z ]*PRIVATE KEY/.test(text)) problems.push("secret-shaped value in the workflow");
  if (/https?:\/\/(?!docs\.n8n\.io)[a-z0-9.-]+\.[a-z]{2,}/i.test(text)) problems.push("literal web address in the workflow");
  if (wf.settings?.saveDataSuccessExecution !== "none") problems.push("successful executions are stored (they can hold personal data); set saveDataSuccessExecution to none");
  return problems;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const p = lintWorkflow(JSON.parse(readFileSync(process.argv[2], "utf8")));
  console.log(p.length ? p.map((x) => "- " + x).join("\n") : "OK: no problems found");
  process.exit(p.length ? 1 : 0);
}
