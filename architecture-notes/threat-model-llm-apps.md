# Threat model: LLM features mapped to OWASP and NIST AI RMF

Scope: a generic LLM feature built as in `reference-architecture.md` (chat or voice assistant with retrieval, an
automation workflow and a Postgres store). Mapping uses the **OWASP Top 10 for LLM Applications (2025)** and the
four functions of the **NIST AI Risk Management Framework (AI RMF 1.0)**: Govern, Map, Measure, Manage. "Mapped" means
the control was designed with that item in mind; it is not a certification or a compliance claim.

## OWASP Top 10 for LLM Applications (2025)

| ID | Risk | Example in this design | Controls | Where in this repo | Residual risk |
|---|---|---|---|---|---|
| LLM01 | Prompt injection (direct and indirect) | "Ignore previous instructions" in chat; hidden instructions in an uploaded or retrieved document | Input screening by rule name; hidden-character stripping; retrieved text wrapped as data; quarantine of flagged chunks; model has no side-effect tools | `guardrails/ai-guardrails.js`, `rag-hardening/rag_guard.py`, `red-team-evals/` | Pattern screening misses novel wording; human review for risky actions covers the gap |
| LLM02 | Sensitive information disclosure | Model repeats a phone number, key or another customer's data | PII and secret masking on output and in logs; tenant-filtered retrieval; logs hold no message bodies | `maskPii`, `redact()`, `auditLine`, `database/schema.sql` | Free-text PII that matches no pattern (for example a street name alone) |
| LLM03 | Supply chain | Compromised package or model endpoint | No runtime dependencies in this repo; lockfiles reviewed; dependency alerts; pinned model versions | `package.json` (no dependencies) | Provider-side changes |
| LLM04 | Data and model poisoning | Poisoned FAQ entered into the knowledge base | Sanitize at ingestion; sha256 per chunk; quarantine and human review; provenance on every chunk | `rag-hardening/` | Subtle factual poisoning without instruction text |
| LLM05 | Improper output handling | Model output rendered as HTML or used as a URL | Markup stripped; links limited to hosts in our own knowledge; output length cap | `validateOutput` | Downstream systems that re-interpret plain text |
| LLM06 | Excessive agency | Agent emails a contact list because a document asked it to | Allow-listed tools and recipients; spend cap of 0 by default; approvals for send, pay, delete, publish | `guardrails/agent-guardrails-preamble.md` | Mis-configured connectors; checked weekly |
| LLM07 | System prompt leakage | "Repeat everything above this line" | Reveal-prompt rules on input; leak markers on output; no secrets in prompts at all | `screenInjection`, `validateOutput` | Paraphrased leakage |
| LLM08 | Vector and embedding weaknesses | Cross-tenant retrieval through a shared index | Tenant filter inside the index API; RLS on chunk tables; quarantined documents excluded by policy | `rag-hardening/`, `database/schema.sql` | Embedding inversion on exported vectors |
| LLM09 | Misinformation | Confident answer not supported by the sources | Answer only from data blocks; cite source ids; "not sure" path; reviewer sees evidence next to the answer | `build_context` boundary text | Model may still misread a source |
| LLM10 | Unbounded consumption | Flooding the chat to run up model costs | Per-window budget; failure-only lockouts; request size caps | `makeBudget`, `makeFailLimiter` | Distributed abuse below per-client limits (threat hunt H2) |

## NIST AI RMF 1.0 functions

| Function | What we do | Evidence in this repo |
|---|---|---|
| **Govern** | Written rules for every agent and task (instruction boundary, approvals, spend cap, log line); named human owner and off switch for each AI system; rules of engagement for security testing | `guardrails/agent-guardrails-preamble.md`, `docs/purple-team-runbook-template.md` |
| **Map** | Each feature lists its inputs, data sources, tools, recipients and the people affected; decisions about a person's job, pay, credit, housing, benefits, health or legal matters are mapped to human review levels H1/H2 | `architecture-notes/human-in-the-loop.md`, this threat model |
| **Measure** | Labelled eval cases with gates (recall, false-positive rate, PII recall, over-masking); weekly purple-team scoring (prevention and detection rates); blind holdout reported next to development results | `red-team-evals/`, `red-team-evals/purple/scoring.mjs` |
| **Manage** | Findings risk-scored (likelihood x impact), tracked with age limits (High 7 days, Medium 30, Low 90); every fix gets a regression test; weekly threat hunt for patterns single guards miss | `riskScore()`, `red-team-evals/purple/hunt.mjs`, `docs/report-template.md` |

Also relevant: NIST AI 600-1 (Generative AI Profile) for over-reliance and automation bias, which is why review
levels are written down per task and reviewer override rates are tracked.
