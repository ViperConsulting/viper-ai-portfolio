# Human-in-the-loop (HITL): terms, review levels and patterns

Every AI system we build has a clear answer to five questions: who reviews its work, what they see, what they can
change, how they stop it, and what is recorded.

## Three terms

| Term | Meaning |
|---|---|
| Human-in-the-loop | A person must approve, edit or reject what the AI prepares before it takes effect. The system cannot finish the action on its own. |
| Human-on-the-loop | The AI acts on its own within set limits, while a person watches results, checks samples and can step in or switch it off. |
| Human-in-command | People decide whether, where and how AI is used at all, set its limits, and can change or retire it at any time. |

## Four review levels (set per task, written down with the reviewer's role)

| Level | Who does what | Typical use |
|---|---|---|
| H1 | The person does the work; AI only suggests | Decisions about people, legal or medical judgments, anything new or untested |
| H2 | AI prepares; a person approves before it is sent or saved | Customer emails, refunds, findings in a review tool |
| H3 | AI acts within limits; a person reviews samples and every exception | Proven, reversible tasks |
| H4 | Fully automated | Only low-risk tasks that are easy to undo |

Any decision about a person's job, pay, credit, housing, benefits, health or legal matters stays at H1 or H2.

## Patterns

- **Approval steps:** drafts wait for a named person; nothing is sent when no one acts.
- **Escalation by risk:** money, rights, health or safety always go to a person, however confident the model is.
- **Sample checks:** a random share of automated work plus every complaint; more after any change.
- **Evidence next to the answer:** reviewers see the sources, so they check instead of trust.
- **Override and off switch:** tested before launch.
- **A record of every decision:** who approved or changed what, and when (`guardrails/audit-chain.mjs`).
- **Corrections become test cases:** reviewer edits feed the eval set (`red-team-evals/cases/`).
- **Measured, not assumed:** track how often reviewers change the AI's work and which errors still get through.

Frameworks this approach is aligned with (not certified to): NIST AI RMF 1.0, NIST AI 600-1, OMB memorandum M-25-21,
EU AI Act Article 14, ISO/IEC 42001.
