#!/usr/bin/env python3
"""scan_secrets.py: a dependency-free secret and sensitive-data scanner for a working tree (no Git history needed).

    python tools/scan_secrets.py [PATH]           # default: the repository root; exit 1 when anything is found
    python tools/scan_secrets.py --json report.json

Built as a pre-publish gate: run it before the first push of a public repo, and in CI on every push. Use gitleaks
as well when you can install it; this script is the zero-install fallback and adds checks specific to publishing a
sanitized portfolio (organization e-mail addresses, internal host names, cloud account and database IDs).

Rules (each finding prints file:line, rule id and a MASKED excerpt; the matched value is never printed in full):
  provider keys      sk-..., sk-ant-..., sk_live_/rk_live_/pk_live_, AKIA..., ghp_/gho_/github_pat_, xox?-, AIza...,
                     whsec_...
  tokens             JWTs (eyJ...), "Bearer <token>" with a literal token
  private keys       PEM private key blocks
  assignments        password/secret/token/api_key/webhook = "<literal>" (a reference such as os.environ[...],
                     process.env.X, $env.X or ${X} is fine)
  webhook URLs       literal https URLs that contain /webhook/ or hooks.
  e-mail addresses   anything not on a reserved example domain; README contact addresses are allow-listed below
  phone numbers      North American numbers outside the fictional 555-0100..555-0199 range
  IP addresses       anything outside the documentation ranges (RFC 5737), loopback and 0.0.0.0
  account / DB IDs   32-hex IDs (cloud account IDs) and UUIDs, except the all-zero synthetic UUIDs used in samples
  internal hosts     organization and infrastructure domains in code or config (allowed in Markdown, except
                     admin or staff paths, which are never allowed)

A line whose comment carries the allow marker (a comment sign, then scan:allow and a reason) is skipped and
counted, so every exception is visible in review.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv", "dist", "build"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2", ".ttf"}
MARKDOWN = {".md", ".markdown"}

# Organization and infrastructure domains that must not appear in code or config of the public repo.
# Assembled from parts so this file does not trip its own rule.
ORG_DOMAINS = [n + "." + t for n, t in (("viperconsulting", "ai"), ("dmvgovsolutions", "com"),
               ("dmventerprisesolutions", "com"), ("permitcentralhq", "com"), ("mystarringbook", "com"),
               ("unbreakablemen", "com"))]
INFRA_HOSTS = [r"[a-z0-9-]+\.up\.railway\.app", r"[a-z0-9-]+\.supabase\.co", r"[a-z0-9-]+\.workers\.dev",
               r"[a-z0-9-]+\.cloudflareaccess\.com", r"n8n\.[a-z0-9.-]+\.[a-z]{2,}"]
# Contact addresses deliberately published in the README front page (and nowhere else).
README_EMAIL_ALLOW = {"sales" + "@" + ORG_DOMAINS[1]}
EXAMPLE_EMAIL = re.compile(r"@(?:[a-z0-9-]+\.)*(?:example\.(?:com|org|net)|example|test|invalid|localhost)\b", re.I)

ALLOW = re.compile(r"(?:#|//|--)\s*scan:allow\b")
ENV_REF = re.compile(r"os\.environ|getenv|process\.env|\$env\.|\$\{[A-Z0-9_]+\}|<[a-z_ -]+>|\{\{|your[-_ ]|placeholder|example|changeme|\*\*\*", re.I)

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}")),
    ("openai-style-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("stripe-key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}")),
    ("stripe-webhook-secret", re.compile(r"\bwhsec_[A-Za-z0-9]{8,}")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer-token", re.compile(r"\bBearer\s+[A-Za-z0-9+/_\-.=]{16,}")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
]
ASSIGN = re.compile(r"""(?i)\b(password|passwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|webhook(?:_url|_secret)?)\b["']?\s*[:=]\s*["']([^"'\s]{6,})["']""")
WEBHOOK_URL = re.compile(r"https?://[^\s\"'<>)]*(?:/webhook(?:-test)?/|hooks\.)[^\s\"'<>)]*", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
PHONE = re.compile(r"(?<![\w.\-/])(?:\+?1[\s.-]?)?\(?([2-9]\d{2})\)?[\s.-]?(\d{3})[\s.-]?(\d{4})(?![\w-])")
IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
HEX32 = re.compile(r"(?<![0-9a-fA-F])[0-9a-f]{32}(?![0-9a-fA-F])")
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
SYNTHETIC_UUID = re.compile(r"^0{8}-0{4}-[0-9]0{3}-[0-9]0{3}-0{10}[0-9a-f]{2}$", re.I)
ADMIN_PATH = re.compile(r"(?:" + "|".join(re.escape(d) for d in ORG_DOMAINS) + r")/(?:hq|admin)\b", re.I)
ORG_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)*(?:" + "|".join(re.escape(d) for d in ORG_DOMAINS) + r")\b", re.I)
INFRA = re.compile(r"\b(?:" + "|".join(INFRA_HOSTS) + r")\b", re.I)


def _mask(value: str) -> str:
    v = value.strip()
    return v[:4] + "…" + f"({len(v)} chars)" if len(v) > 6 else "…"


def _ip_ok(ip: str) -> bool:
    return ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.")) or ip == "0.0.0.0"


def scan_text(text: str, rel: str) -> tuple[list[dict], int]:
    findings, allowed = [], 0
    is_md = Path(rel).suffix.lower() in MARKDOWN
    is_readme = Path(rel).name.lower() == "readme.md" and "/" not in rel.replace("\\", "/")
    for no, line in enumerate(text.splitlines(), 1):
        if ALLOW.search(line):
            allowed += 1
            continue
        hits: list[tuple[str, str]] = []
        for rid, rx in RULES:
            hits += [(rid, m.group()) for m in rx.finditer(line)]
        for m in ASSIGN.finditer(line):
            if not ENV_REF.search(m.group(2)):
                hits.append(("literal-" + m.group(1).lower(), m.group(2)))
        for m in WEBHOOK_URL.finditer(line):
            if not ENV_REF.search(m.group()) and "example" not in m.group():
                hits.append(("webhook-url", m.group()))
        for m in EMAIL.finditer(line):
            addr = m.group()
            if EXAMPLE_EMAIL.search(addr) or (is_readme and addr.lower() in README_EMAIL_ALLOW):
                continue
            hits.append(("email", addr))
        for m in PHONE.finditer(line):
            if m.group(2) == "555" and m.group(3).startswith("01"):
                continue
            hits.append(("phone", m.group()))
        for m in IPV4.finditer(line):
            if not _ip_ok(m.group(1)):
                hits.append(("ip-address", m.group(1)))
        for m in HEX32.finditer(line):
            hits.append(("account-id-hex32", m.group()))
        for m in UUID.finditer(line):
            if not SYNTHETIC_UUID.match(m.group()):
                hits.append(("uuid-id", m.group()))
        for m in ADMIN_PATH.finditer(line):
            hits.append(("admin-url", m.group()))
        if not is_md:
            for m in ORG_HOST.finditer(line):
                hits.append(("org-host-in-code", m.group()))
        for m in INFRA.finditer(line):
            hits.append(("infra-host", m.group()))
        for rid, val in hits:
            findings.append({"file": rel, "line": no, "rule": rid, "excerpt": _mask(val)})
    return findings, allowed


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in SKIP_EXT or name.endswith(".zip"):
                continue
            yield p


def scan(root: Path) -> dict:
    root = root.resolve()
    findings, allowed, files = [], 0, 0
    for p in iter_files(root):
        rel = p.relative_to(root).as_posix()
        if rel.startswith(".env") and not rel.endswith(".example"):
            findings.append({"file": rel, "line": 0, "rule": "env-file-present", "excerpt": "…"})
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        files += 1
        f, a = scan_text(text, rel)
        findings += f
        allowed += a
    return {"root": str(root), "files_scanned": files, "findings": findings, "allowed_lines": allowed}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Secret and sensitive-data scan of a working tree.")
    ap.add_argument("path", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--json", help="write the full report to this file")
    args = ap.parse_args(argv)
    rep = scan(Path(args.path))
    for f in rep["findings"]:
        print(f"{f['file']}:{f['line']}: {f['rule']}: {f['excerpt']}")
    print(f"Scanned {rep['files_scanned']} files: {len(rep['findings'])} finding(s), {rep['allowed_lines']} line(s) marked scan:allow.")
    if args.json:
        Path(args.json).write_text(json.dumps(rep, indent=2), encoding="utf-8")
    return 1 if rep["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
