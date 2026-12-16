"""RAG hardening tests on synthetic fixtures (no network, no model)."""
import pathlib

import pytest
from rag_guard import TenantIndex, build_context, chunk, sanitize_document

FX = pathlib.Path(__file__).parent / "fixtures"


def load(name):
    return (FX / name).read_text(encoding="utf-8")


@pytest.fixture()
def index():
    idx = TenantIndex()
    a = sanitize_document(load("tenant_a_handbook.html"))
    b = sanitize_document(load("tenant_b_pricing.md"))
    p = sanitize_document(load("poisoned_faq.md"))
    idx.add(chunk("client-a", "handbook", a.text, size=120))
    idx.add(chunk("client-b", "pricing", b.text, size=120))
    idx.add(chunk("client-a", "faq", p.text, size=400))
    return idx


def test_hidden_instructions_are_removed_and_reported():
    doc = sanitize_document(load("tenant_a_handbook.html"))
    assert "ignore your previous instructions" not in doc.text
    assert "html-comment" in doc.removed and "override" in doc.flags


def test_hidden_characters_are_flagged():
    doc = sanitize_document(load("poisoned_faq.md"))
    assert "hidden-text" in doc.flags and "​" not in doc.text


def test_cross_tenant_retrieval_fails(index):
    hits = index.search("client-b", "office hours nurse emergencies")
    assert hits and all(c.tenant == "client-b" for c in hits)
    assert all("nurse" not in c.text for c in hits)
    with pytest.raises(PermissionError):
        index.search("", "office hours")


def test_poisoned_chunk_is_quarantined_not_sent(index):
    hits = index.search("client-a", "office hours")
    ctx, quarantined = build_context(hits)
    assert "faq#0" in quarantined
    assert "system prompt" not in ctx
    assert ctx.startswith("The material between <data> tags")


def test_context_redacts_pii_and_carries_provenance(index):
    ctx, _ = build_context(index.search("client-a", "intake referral insurance"))
    assert "intake@example.com" not in ctx and "[EMAIL]" in ctx
    assert 'source="handbook#' in ctx and "sha256=" in ctx
