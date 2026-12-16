# Applied AI Engineer

**Harun (Aaron) Yimam** · Founder and Chief Solutions Architect — Viper Consulting™ · [Back to README](../../README.md)

## What I bring

I make LLM features measurable and safe: labelled eval sets, gates in CI, guardrails on input, retrieval and output,
and honest reporting of what the system still misses.

## Proof in this repo

| Skill | Where to look |
|---|---|
| Eval harness with recall, false-positive rate, PII recall and over-masking gates (Python and Node) | [red-team-evals/run_evals.py](../../red-team-evals/run_evals.py), [run_evals.mjs](../../red-team-evals/run_evals.mjs) |
| Attack catalog: injection and jailbreak strings, hidden characters, look-alike honest questions | [red-team-evals/attacks.mjs](../../red-team-evals/attacks.mjs) |
| Prompt-injection screening, output validation, link allow-lists, prompt-leak markers | [guardrails/ai-guardrails.js](../../guardrails/ai-guardrails.js) |
| RAG hardening: sanitizing, provenance, tenant isolation, quarantine, data boundary | [rag-hardening/rag_guard.py](../../rag-hardening/rag_guard.py) |
| Redaction utility for pipelines and traces | [guardrails/redact.py](../../guardrails/redact.py) |

The Python eval report lists its own misses: the lighter Python screen catches fewer attack strings than the Node
library. Showing the gap is the point; it tells you where a rule or a human reviewer is needed.

## In my work (private code)

- Product evaluations that report blind-holdout results next to development results (Viper Wardline™, Viper-CPRS™).
- AI services used in my projects: Claude (with MCP connectors for agent workflows), ElevenLabs voice narration,
  Gemini image generation.
- Patent work in AI/ML, image processing and wireless (5G/6G) as a USPTO examiner and in private practice.

```bash
python red-team-evals/run_evals.py && python -m pytest -q
```
