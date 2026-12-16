# AI Automation & Integration Engineer

**Harun (Aaron) Yimam** · Founder and Chief Solutions Architect — Viper Consulting™ · [Back to README](../../README.md)

## What I bring

I connect AI to the systems a business already runs, one workflow at a time, with validation, logging and human
approval built in, and I keep secrets and endpoints out of code.

## Proof in this repo

| Skill | Where to look |
|---|---|
| Webhook intake with header auth, field allow-lists, length caps and injection flags | [automation-workflows/lead-intake-demo.workflow.json](../../automation-workflows/lead-intake-demo.workflow.json) |
| Workflow linting before import (unreachable nodes, unauthenticated webhooks, hard-coded URLs, embedded credentials) | [automation-workflows/workflow-lint.mjs](../../automation-workflows/workflow-lint.mjs) |
| Parameterized writes into a tenant-scoped Postgres table with RLS | [database/schema.sql](../../database/schema.sql) |
| PII-free notifications and audit lines | [guardrails/ai-guardrails.js](../../guardrails/ai-guardrails.js) (`auditLine`, `maskPii`) |
| Environment-variable configuration and a pre-publish secret gate | [.env.example](../../.env.example), [tools/scan_secrets.py](../../tools/scan_secrets.py) |

## In my work (private code)

- Self-hosted n8n on Railway, with the editor behind Cloudflare Access (Zero Trust) and only the needed webhook paths public.
- Cloudflare Workers with D1 for web endpoints, lead forms, website chat and security event logging.
- Multi-AI-agent SaaS CRM editions (missed-call text back, AI receptionist, follow-up, review requests).
- Voice AI receptionist: free pilot with Client A (home-health, pilot).
- GitHub Actions CI: unit tests, red-team suite and secret scan on every push.

## Check it in two minutes

```bash
node automation-workflows/workflow-lint.mjs automation-workflows/lead-intake-demo.workflow.json
node --test
```
