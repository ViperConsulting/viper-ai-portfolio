# guardrails/

| File | What it does |
|---|---|
| `ai-guardrails.js` | Pure, dependency-free guardrails for an LLM feature: `screenInjection` (rule names only, never the text), `maskPii`, `auditLine`, `makeBudget` (cost cap), `makeFailLimiter` (key-guessing lockout that never slows the real user), `validateOutput` (length, markup, link allow-list, secrets, prompt-leak markers), `safeFileName`, `cleanField` |
| `ai-guardrails.test.mjs` | 7 tests driven by the attack catalog in `../red-team-evals/attacks.mjs` |
| `redact.py` | `redact()`, `redact_record()` and a lighter `screen_injection()` for Python pipelines |
| `audit-chain.mjs` | Tamper-evident, hash-chained log of human review decisions; stores the payload hash, never the text |
| `agent-guardrails-preamble.md` | The prompt block placed above every scheduled agent task: instruction boundary, allowed tools and recipients, spend cap, approvals, output rules, caps, log line, memory rules |

Honest limits: pattern screening catches common attacks, not all of them. It is one layer, paired with output checks,
least-privilege tools and human approval for anything that sends, pays, deletes or publishes.
