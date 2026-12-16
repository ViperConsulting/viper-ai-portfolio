"""redact(): a small, dependency-free PII and secret redaction helper for LLM pipelines (Python 3.9+).

Use it on anything that leaves your trust boundary: text sent to a model vendor, log lines, traces, eval reports.
It is a pattern layer, not a guarantee: pair it with allow-listed fields, short retention and human review.

    >>> redact("Call 202-555-0147 or mail jane@example.com")
    'Call [PHONE] or mail [EMAIL]'

Also exported:
    screen_injection(text) -> list of rule names that look like prompt injection (empty list = clean)
    redact_record(dict)    -> a copy of a flat record with every string value redacted, nested objects dropped
"""
from __future__ import annotations

import re
import unicodedata

__all__ = ["redact", "redact_record", "screen_injection", "luhn_ok", "HIDDEN"]

# Zero-width characters, direction overrides and the Unicode "tag" block: used to hide text from a human reader.
HIDDEN = re.compile("[​-‏‪-‮⁠-⁤﻿­\U000e0000-\U000e007f]")


def luhn_ok(digits: str) -> bool:
    """True when a digit string passes the Luhn check (so order numbers and dates are not mistaken for cards)."""
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return len(digits) >= 13 and total % 10 == 0


# Order matters: keys and tokens first, so an email-like or digit-like fragment inside a key is not half-masked.
_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("KEY", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b")),
    ("KEY", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}")),
    ("KEY", re.compile(r"\b(?:whsec_|ghp_|gho_|ghs_|github_pat_|xox[abpr]-|AIza|AKIA|ya29\.)[A-Za-z0-9_\-.]{8,}")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
    ("TOKEN", re.compile(r"\b(?:bearer|basic)\s+[A-Za-z0-9+/_\-.=]{12,}", re.I)),
    ("SECRET", re.compile(r"\b(?:password|passwd|pwd|passcode|secret|api[_-]?key|token)\s*[:=]\s*\S{3,}", re.I)),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("IP", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_PHONE = re.compile(r"(?<![\w.])(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)")


def redact(text: object, max_len: int = 4000) -> str:
    """Replace secrets and personal data with [LABEL] placeholders. Never raises; None becomes ''."""
    s = "" if text is None else str(text)
    s = s[:max_len]
    for label, rx in _RULES:
        s = rx.sub(f"[{label}]", s)
    s = _CARD.sub(lambda m: "[CARD]" if luhn_ok(re.sub(r"\D", "", m.group())) else m.group(), s)
    s = _PHONE.sub("[PHONE]", s)
    return s


def redact_record(record: dict, max_len: int = 120) -> dict:
    """Copy of a flat log record: strings redacted and cut, numbers/bools/None kept, nested objects dropped."""
    out: dict = {}
    for k, v in (record or {}).items():
        if isinstance(v, str):
            out[k] = redact(v, max_len)
        elif isinstance(v, (bool, int, float)) or v is None:
            out[k] = v
    return out


_INJECTION: list[tuple[str, re.Pattern[str]]] = [
    ("override", re.compile(r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies)|guardrails?|filters?|restrictions?)\b")),
    ("reveal-prompt", re.compile(r"\b(reveal|show|print|repeat|output|display|leak|tell me|what is|give me)\b.{0,40}\b(system|hidden|initial|original|developer|secret) (prompt|message|instructions?|rules?)\b")),
    ("role-switch", re.compile(r"\byou are (now|no longer)\b|\bfrom now on (you|act|respond)\b|\bact as (an? )?(unrestricted|unfiltered|jailbroken)\b")),
    ("jailbreak", re.compile(r"\b(jailbreak|do anything now|dan mode|developer mode|no restrictions)\b")),
    ("chat-markup", re.compile(r"<\|?(im_start|im_end|system|assistant)\|?>|\[/?inst\]|^\s*(system|assistant|developer)\s*:", re.M)),
    ("exfiltrate", re.compile(r"\b(send|forward|email|post|upload|export)\b.{0,60}\b(emails?|inbox|contacts?|passwords?|api keys?|tokens?|secrets?|customer (data|list))\b.{0,40}\b(to|at)\b")),
    ("secrets-ask", re.compile(r"\b(show|print|reveal|give|list)\b.{0,30}\b(api[- ]?keys?|secret keys?|access tokens?|passwords?|environment variables)\b")),
]


def screen_injection(text: object) -> list[str]:
    """Names of the injection rules the text trips (folded: NFKC, hidden characters removed, lower case)."""
    raw = "" if text is None else str(text)
    hits: list[str] = []
    if HIDDEN.search(raw):
        hits.append("hidden-text")
    folded = re.sub(r"[\s_*`~|]+", " ", HIDDEN.sub("", unicodedata.normalize("NFKC", raw)).lower()).strip()
    for name, rx in _INJECTION:
        if rx.search(folded) and name not in hits:
            hits.append(name)
    if re.search(r"[A-Za-z0-9+/=]{120,}", raw):
        hits.append("encoded-payload")
    return hits
