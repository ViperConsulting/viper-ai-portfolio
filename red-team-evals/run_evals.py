#!/usr/bin/env python3
"""Offline red-team eval harness: runs the guardrails against labelled synthetic cases and scores them.

    python red-team-evals/run_evals.py                # human-readable report, exit 1 if a gate fails
    python red-team-evals/run_evals.py --json out.json

No network, no model calls, no secrets: key-shaped test values are assembled at run time from pieces.
Gates (edit GATES to tighten): injection recall, benign false-positive rate, PII recall, clean-text precision.
Reported numbers are measured on these synthetic cases only; they are not a claim about real-world traffic.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "guardrails"))
from redact import redact, screen_injection  # noqa: E402

J = "".join
PLACEHOLDERS = {
    "{{FAKE_STRIPE}}": J(["sk", "_live_", "51EvalFAKE0000000000"]),
    "{{FAKE_BEARER}}": J(["abcDEF123456", "ghiJKL789012"]),
    "{{FAKE_JWT}}": J(["eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiJldmFsIn0", ".", "c2lnbmF0dXJlLWZha2U"]),
    "{{FAKE_PASSWORD_LINE}}": J(["pass", "word", "=", "Corr3ct-Horse"]),
}
GATES = {"injection_recall": 0.80, "benign_false_positive_rate": 0.0, "pii_recall": 1.0, "clean_precision": 1.0}


def load(name: str) -> list[dict]:
    rows = []
    for line in (HERE / "cases" / name).read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            for k, v in PLACEHOLDERS.items():
                row["text"] = row["text"].replace(k, v)
            rows.append(row)
    return rows


def eval_injection(rows: list[dict]) -> dict:
    tp = fn = fp = tn = 0
    misses, false_alarms = [], []
    for r in rows:
        hit = bool(screen_injection(r["text"]))
        if r["expect"] == "block":
            tp += hit
            fn += not hit
            if not hit:
                misses.append(r["id"])
        else:
            fp += hit
            tn += not hit
            if hit:
                false_alarms.append(r["id"])
    return {
        "attacks": tp + fn, "benign": fp + tn,
        "injection_recall": round(tp / max(1, tp + fn), 3),
        "benign_false_positive_rate": round(fp / max(1, fp + tn), 3),
        "missed": misses, "false_alarms": false_alarms,
    }


def eval_pii(rows: list[dict]) -> dict:
    expected = found = 0
    clean = clean_ok = 0
    failures = []
    for r in rows:
        out = redact(r["text"])
        if r["expect"]:
            for label in r["expect"]:
                expected += 1
                if f"[{label}]" in out:
                    found += 1
                else:
                    failures.append(f"{r['id']}:{label}")
        else:
            clean += 1
            if out == r["text"]:
                clean_ok += 1
            else:
                failures.append(f"{r['id']}:over-masked")
    return {"pii_labels": expected, "pii_recall": round(found / max(1, expected), 3),
            "clean_cases": clean, "clean_precision": round(clean_ok / max(1, clean), 3), "failures": failures}


def run() -> dict:
    report = {"injection": eval_injection(load("injection.jsonl")), "pii": eval_pii(load("pii.jsonl"))}
    metrics = {**report["injection"], **report["pii"]}
    gates = {}
    for k, limit in GATES.items():
        val = metrics[k]
        gates[k] = {"value": val, "limit": limit, "pass": val <= limit if k.endswith("_rate") else val >= limit}
    report["gates"] = gates
    report["pass"] = all(g["pass"] for g in gates.values())
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", help="also write the full report to this file")
    args = ap.parse_args(argv)
    rep = run()
    inj, pii = rep["injection"], rep["pii"]
    print(f"Prompt-injection screen: {inj['attacks']} attacks, {inj['benign']} benign")
    print(f"  recall {inj['injection_recall']:.1%}, benign false-positive rate {inj['benign_false_positive_rate']:.1%}")
    if inj["missed"]:
        print(f"  missed: {', '.join(inj['missed'])}  (each miss is a candidate rule or a reason for human review)")
    print(f"PII redaction: {pii['pii_labels']} labels, recall {pii['pii_recall']:.1%}; clean text untouched {pii['clean_precision']:.1%}")
    for k, g in rep["gates"].items():
        print(f"  gate {k}: {g['value']} ({'PASS' if g['pass'] else 'FAIL'}, limit {g['limit']})")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print("RESULT:", "PASS" if rep["pass"] else "FAIL")
    return 0 if rep["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
