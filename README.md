# Viper AI Portfolio

**Harun (Aaron) Yimam** · Founder and Chief Solutions Architect — Viper Consulting™

Secure, human-in-the-loop AI systems: guardrails, red-team evaluations, RAG hardening, automation workflows and
multi-tenant data design. This repository is a **sanitized public sample** of that work. Everything here runs offline,
uses synthetic data only, and has its tests in the repo.

> What this repo is, and is not. The products and client systems it comes from stay private (core logic, live data
> pipelines, prompts and datasets). What you see here are small, generic building blocks and documentation written for
> review. Products named below are prototypes or pilots, not production deployments.

---

## Start here by role

| If you are hiring for... | Read this page | Fastest proof in this repo |
|---|---|---|
| AI Automation & Integration Engineer | [docs/roles/ai-automation-integration-engineer.md](docs/roles/ai-automation-integration-engineer.md) | [automation-workflows/](automation-workflows/) |
| Solutions Architect | [docs/roles/solutions-architect.md](docs/roles/solutions-architect.md) | [architecture-notes/](architecture-notes/) |
| Applied AI Engineer | [docs/roles/applied-ai-engineer.md](docs/roles/applied-ai-engineer.md) | [red-team-evals/](red-team-evals/), [rag-hardening/](rag-hardening/) |
| AI Enablement Consultant | [docs/roles/ai-enablement-consultant.md](docs/roles/ai-enablement-consultant.md) | [architecture-notes/human-in-the-loop.md](architecture-notes/human-in-the-loop.md) |
| Agentic Systems Engineer | [docs/roles/agentic-systems-engineer.md](docs/roles/agentic-systems-engineer.md) | [guardrails/agent-guardrails-preamble.md](guardrails/agent-guardrails-preamble.md) |

## Overview

- **22+ years (since 2004)** of limitation-by-limitation technical analysis: nearly 3 years as a USPTO Patent Examiner
  (400+ applications examined), then private-practice patent work in electrical engineering (3,000+ applications
  prosecuted; wireless, 5G/6G, image processing, AI/ML).
- **Founder, Viper Consulting™ (2023 – present):** designs and builds AI systems with guardrails and human review:
  multi-AI-agent SaaS CRM editions, a Voice AI receptionist, AI agents for internal operations, and the prototypes below.
- **Security practice on our own systems:** a weekly purple-team exercise runs offline red-team tests on every push and
  harmless, tagged live checks against our own sites. The Dec 14, 2026 weekly suite ran **63 cases (41 offline, 22 live)**.
- **Education:** B.S., Electrical Engineering, Virginia Tech.

## Skills matrix

| Area | Shown in this repo | Used in my work (private code) |
|---|---|---|
| LLM guardrails: prompt-injection screening, PII/secret redaction, output validation, cost caps | [guardrails/](guardrails/) | Website chat, voice and form intake |
| Red-team evals with gates (precision/recall, false-positive rate) | [red-team-evals/](red-team-evals/) | Weekly purple-team suite in CI |
| Threat hunting, detection scoring and structured security events | [red-team-evals/purple/](red-team-evals/purple/), [guardrails/security-events.mjs](guardrails/security-events.mjs) | Security event logs on our own sites |
| RAG hardening: sanitizing, provenance, tenant isolation, quarantine | [rag-hardening/](rag-hardening/) | Knowledge assistants |
| Human-in-the-loop design and tamper-evident audit logs | [guardrails/audit-chain.mjs](guardrails/audit-chain.mjs), [architecture-notes/human-in-the-loop.md](architecture-notes/human-in-the-loop.md) | Review queues in our prototypes |
| Threat modeling: OWASP Top 10 for LLM Applications, NIST AI RMF | [architecture-notes/](architecture-notes/) | Every AI build |
| Workflow automation (n8n), webhooks, validation | [automation-workflows/](automation-workflows/), [n8n-code/lead-normalize.js](automation-workflows/n8n-code/lead-normalize.js) | Self-hosted n8n on Railway behind Cloudflare Access |
| Postgres multi-tenancy with row-level security | [database/](database/), [typescript/src/pg-tenant.ts](typescript/src/pg-tenant.ts) | Supabase (Postgres) in prototypes |
| Secret scanning and publish gates | [tools/scan_secrets.py](tools/scan_secrets.py) | Secret scan in CI |
| TypeScript: typed Worker and guardrail samples | [typescript/](typescript/) | Next.js API routes, Cloudflare Workers, React (TSX) front ends |
| Edge and cloud: Workers, D1, uptime monitoring, retries and circuit breaking | [edge/](edge/), [typescript/src/worker-handler.ts](typescript/src/worker-handler.ts) | Cloudflare Workers, D1, Cloudflare Access (Zero Trust), GitHub Actions |
| AI services | Architecture notes | Claude with MCP connectors for agent workflows, ElevenLabs voice narration, Gemini image generation |
| Languages | JavaScript (Node.js), TypeScript, Python, SQL | Same |
| Delivery | | Scrum, XP, Kanban, and Infrastructure as Code (Terraform, AWS) |

## Repository map

```
guardrails/            screenInjection, maskPii, validateOutput, budgets, audit chain (Node) + redact() (Python)
red-team-evals/        attack catalog, labelled synthetic cases, run_evals.py / run_evals.mjs with pass/fail gates
  purple/              threat hunt (H1-H5) and purple-team scoring, with a synthetic event fixture
rag-hardening/         sanitize -> chunk with provenance -> tenant-filtered retrieval -> quarantined, redacted context
architecture-notes/    reference architecture (Mermaid), threat model (OWASP LLM Top 10 + NIST AI RMF), HITL levels
automation-workflows/  sample n8n lead-intake workflow (webhook -> validate -> log -> notify) and a workflow linter
database/              multi-tenant Postgres schema with forced row-level security, and a walk-through
docs/                  role pages, purple-team runbook template, report template
edge/                  Workers samples: uptime monitor (cron + D1), D1 query helpers, retry/backoff/circuit breaker
tools/                 scan_secrets.py, the pre-publish secret scanner used on this repo
typescript/            typed Worker handler, webhook signature check, guardrail pipeline, rate limiter, Postgres tenant transactions (+ tests)
```

## Architecture at a glance

```mermaid
flowchart LR
  U[User, caller or document] --> IN[Input guardrails<br/>screen, clean fields, size caps]
  IN -->|flagged| H[Human review queue]
  IN --> R[Retrieval<br/>tenant-filtered, quarantined chunks out]
  R --> M[LLM call<br/>budget cap, no unneeded tools]
  M --> OUT[Output guardrails<br/>redact, link allow-list, leak check]
  OUT -->|risky action| H
  OUT --> A[Answer or draft]
  H -->|approve / edit / reject| A
  IN -.-> LOG[(Audit log<br/>hash-chained, no payload text)]
  OUT -.-> LOG
  H -.-> LOG
  LOG -.-> HUNT[Weekly threat hunt and purple-team scoring]
```

More detail: [architecture-notes/reference-architecture.md](architecture-notes/reference-architecture.md).

## Run the evals and tests

Requirements: Node.js 20+ and Python 3.9+ with pytest. No install step, no network, no keys. Type-checking the
TypeScript samples (`npm run typecheck`) needs `npm install` for TypeScript and the Node type definitions.

```bash
node --test                                  # guardrails, security events, edge Workers, n8n code, evals, hunt, lint (70 tests)
node --test "typescript/test/*.test.ts"       # TypeScript samples on Node 22.18+ (25 tests); or: npm run test:ts
python -m pytest -q                          # redact(), eval harness, RAG hardening, schema checks, secret scanner
python red-team-evals/run_evals.py           # human-readable eval report; exit 1 if a gate fails
node red-team-evals/run_evals.mjs            # same cases against the Node guardrails
node red-team-evals/purple/hunt.mjs --json red-team-evals/purple/fixtures/events.synthetic.json
node automation-workflows/workflow-lint.mjs automation-workflows/lead-intake-demo.workflow.json
python tools/scan_secrets.py                 # must print 0 findings
```

The Python eval report shows its misses on purpose: the lighter Python screen catches fewer of the attack strings than
the Node library, and the report lists which ones. Measured numbers apply to these synthetic cases only.

## Products and pilots (described, not published)

Source code for these stays private. Public pages:

- **Viper PubPro™**: patent publication quality pipeline with deterministic checks, a named human reviewer for every
  finding and a tamper-evident log. Prototype, latest release 1.18.0 (Dec 19, 2026). [viperconsulting.ai/viper-pubpro](https://viperconsulting.ai/viper-pubpro)
- **Viper BioSeq Search™**: DNA, RNA and protein sequence search for patent examination; matches come from exact
  sequence alignment, and the examiner decides what goes in the file. Prototype, latest release 1.8.0. [viperconsulting.ai/viper-bioseq-search](https://viperconsulting.ai/viper-bioseq-search)
- **Viper Wardline™**: a child-safety and human-in-the-loop gateway for AI products used by children. Prototype, latest
  release 1.12.2 (Dec 18, 2026). [viperconsulting.ai/viper-wardline](https://viperconsulting.ai/viper-wardline)
- **Viper-CPRS™**: a pre-inference checkpoint in front of AI calls (prompt-injection blocking, routing of marked or
  sensitive text, tokenized personal data, hash-chained audit log). Prototype, latest release 1.5.0 (Dec 18, 2026). [viperconsulting.ai/viper-cprs](https://viperconsulting.ai/viper-cprs)
- **PermitCentral**: weekday building-permit lead feed for contractors and suppliers. [permitcentralhq.com](https://permitcentralhq.com)
- **Voice AI receptionist**: free pilot with Client A (home-health, pilot).
- **Human-in-the-loop approach**: [viperconsulting.ai/human-in-the-loop](https://viperconsulting.ai/human-in-the-loop)

Our product evaluations report blind-holdout results next to development results, including when the holdout numbers
are low; that is why a person stays in the loop.

## Credentials

- Earned: Certified TANDBERG Support Engineer (2004) · HIPAA Basics Certified (Stampwell, 2026) · Bloodborne Pathogen
  Certified (2026)
- Legal AI certificates (2026): Harvey Academy: AI for Legal Basics · Harvey Academy: AI Analysis for Legal
  Workflows · Thomson Reuters Legal Learning Hub: Legal AI Leader · LexisNexis AI Prompt Essentials
- In progress: **PMP** · Claude Certified Architect · AWS Certified Solutions Architect – Associate · AWS Certified
  Generative AI Developer – Professional · CompTIA Security+
- Book: *AI/ML Under The Hood: Learn And Make A Career Pivot* ([Amazon](https://www.amazon.com/dp/B0HVBGDNNR))

## Contact

- Email: sales@dmvgovsolutions.com
- Web: [viperconsulting.ai](https://viperconsulting.ai)
- LinkedIn: [linkedin.com/in/harun-aaron-yimam-50a8251b](https://www.linkedin.com/in/harun-aaron-yimam-50a8251b/)

## License

All rights reserved — viewing permitted for evaluation. See [LICENSE](LICENSE). This repository is public so that
employers and clients can review the work; it is not offered for reuse. For any other use, ask first.
