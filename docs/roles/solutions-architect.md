# Solutions Architect

**Harun (Aaron) Yimam** · Founder and Chief Solutions Architect — Viper Consulting™ · [Back to README](../../README.md)

## What I bring

I design AI systems end to end (edge, data, model calls, automation, review queues and logging) and I write down the
risks and the controls before building. My background is 22+ years (since 2004) of limitation-by-limitation technical
analysis: nearly 3 years as a USPTO Patent Examiner and private-practice patent work in electrical engineering. That is
the same discipline as mapping requirements to components and controls.

## Proof in this repo

| Skill | Where to look |
|---|---|
| Reference architecture with sequence and deployment diagrams (Mermaid) | [architecture-notes/reference-architecture.md](../../architecture-notes/reference-architecture.md) |
| Threat model mapped to OWASP Top 10 for LLM Applications and NIST AI RMF | [architecture-notes/threat-model-llm-apps.md](../../architecture-notes/threat-model-llm-apps.md) |
| Human-in-the-loop review levels and patterns | [architecture-notes/human-in-the-loop.md](../../architecture-notes/human-in-the-loop.md) |
| Multi-tenant data design with forced row-level security, verified on PostgreSQL 16 | [database/](../../database/) |
| Fail-closed defaults: no tenant means no rows, no budget means no model call | `database/schema.sql`, `makeBudget` |

## In my work (private code)

- Prototypes built to this pattern: Viper PubPro™, Viper BioSeq Search™, Viper Wardline™ and Viper-CPRS™ (public
  pages linked from the README).
- Edge: Cloudflare Workers and D1; identity-aware access for staff pages (Cloudflare Access).
- Delivery practices: Scrum, XP, Kanban, and Infrastructure as Code (Terraform, AWS).
- PMP Training (in progress, 35-hour course): Agile and Scrum · requirements gathering and stakeholder engagement
  (business analysis) · project rollout, change management and operational handoff.

## Education

B.S., Electrical Engineering, Virginia Tech.
