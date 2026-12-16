# Lets `python -m pytest` at the repository root import the helpers in each folder (no install step, no network).
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent
for folder in ("guardrails", "red-team-evals", "rag-hardening", "tools"):
    sys.path.insert(0, str(ROOT / folder))
