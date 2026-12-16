# red-team-evals/

Offline, repeatable attacks against our own guardrails, scored with pass/fail gates.

| File | Purpose |
|---|---|
| `attacks.mjs` | Attack catalog: 24 injection and jailbreak strings (including hidden-character and Spanish variants), honest look-alike questions for false-positive checks, XSS strings, path tricks, hostile file names, fake secrets assembled at run time, and leak patterns |
| `cases/injection.jsonl` | 42 labelled cases: 27 attacks (direct, indirect, exfiltration) and 15 benign |
| `cases/pii.jsonl` | 13 labelled cases: 10 with personal data or secrets (placeholders filled at run time), 3 clean |
| `run_evals.py` | Python harness: recall, benign false-positive rate, PII recall, clean-text precision; gates; `--json` report |
| `run_evals.mjs` | The same cases against the Node guardrails library |
| `purple/hunt.mjs` | Weekly threat hunt over exported security events (H1 to H5) |
| `purple/scoring.mjs` | Purple-team scoring: PASS / PARTIAL / GAP / FAIL / ERROR, risk score, weekly rates |
| `purple/fixtures/events.synthetic.json` | Synthetic events with a planted attack chain and distributed guessing |

```bash
python red-team-evals/run_evals.py
node red-team-evals/run_evals.mjs
node red-team-evals/purple/hunt.mjs --json red-team-evals/purple/fixtures/events.synthetic.json
```

Adding a case: add a line to a JSONL file (or a string to `attacks.mjs`). Keep it synthetic and offline: no real
key, no real person's details, no live address that triggers an action. A miss is a finding: add a rule, or document
why a person reviews that case instead.
