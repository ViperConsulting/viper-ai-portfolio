# rag-hardening/

`rag_guard.py` shows four controls for retrieval-augmented generation, with synthetic fixtures and tests:

1. **Sanitize at ingestion:** strip HTML comments, script/style blocks and invisible characters, and report
   instruction-like text instead of silently passing it on (OWASP LLM01, LLM04).
2. **Chunk with provenance:** tenant, document id, chunk number and sha256 on every chunk.
3. **Tenant isolation inside the index:** `search()` requires a tenant and filters before ranking, so a caller cannot
   forget the filter (LLM08). The same rule is enforced again in Postgres by row-level security (`../database/`).
4. **Quarantine and wrap:** flagged chunks never reach the model and are listed for human review; the rest are
   redacted and wrapped as `<data source=...>` blocks under an explicit instruction boundary (LLM01, LLM02, LLM09).

A toy keyword scorer stands in for embeddings: the access-control and provenance shape is the point. Fixtures are
fictional (`fixtures/`), including one deliberately poisoned FAQ.

```bash
python -m pytest -q rag-hardening
```
