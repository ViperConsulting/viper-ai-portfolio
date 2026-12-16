# Agentic Systems Engineer

**Harun (Aaron) Yimam** · Founder and Chief Solutions Architect — Viper Consulting™ · [Back to README](../../README.md)

## What I bring

I run AI agents that do real operational work under tight rules: fixed tools and recipients, a spend cap of zero by
default, approvals for anything irreversible, a log line for every run, and outside text treated as data, never as
instructions.

## Proof in this repo

| Skill | Where to look |
|---|---|
| Agent guardrails preamble: instruction boundary, allowed tools and sources, recipients, money, approvals, output rules, caps, log line, memory | [guardrails/agent-guardrails-preamble.md](../../guardrails/agent-guardrails-preamble.md) |
| Tamper-evident record of human approvals | [guardrails/audit-chain.mjs](../../guardrails/audit-chain.mjs) |
| Indirect-injection defenses for documents agents read | [rag-hardening/](../../rag-hardening/) |
| Cost and abuse caps | `makeBudget`, `makeFailLimiter` in [guardrails/ai-guardrails.js](../../guardrails/ai-guardrails.js) |
| Detection across many events (threat hunt) and scoring | [red-team-evals/purple/](../../red-team-evals/purple/) |

## In my work (private code)

- 17 department AI agents and scheduled agent tasks built on Claude with MCP connectors, each started from the
  guardrails preamble.
- A weekly purple-team exercise that also runs from GitHub Actions without an LLM; the Dec 14, 2026 run covered 63
  cases (41 offline, 22 live).
- "Paper red team" for scheduled tasks: for each task family, can outside text cause exfiltration, spending or a
  destructive action? A task passes only when a setting (attached connectors, fixed recipients) blocks it, not only
  the prompt.
