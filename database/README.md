# database/

`schema.sql` is a generic multi-tenant Postgres schema (tenants, leads, documents, chunks, an append-only audit log)
with **row-level security enabled and forced** on every table.

- The application connects as a non-owner role and sets `app.tenant_id` per transaction; policies scope every read and
  write to it. No tenant set means no rows: it fails closed.
- `WITH CHECK` stops writes into another tenant.
- Chunks of a quarantined document are invisible to retrieval, even inside the right tenant.
- The audit log is insert-and-read only for the app role; nobody updates or deletes through it.
- Grants follow least privilege; `PUBLIC` gets nothing.

`rls-demo.sql` walks through it on a scratch database (two fictional tenants). It was run against PostgreSQL 16:
Tenant A sees its 1 lead, Tenant B sees 0, no tenant sees 0, and a cross-tenant insert is refused with
"new row violates row-level security policy". `test_schema.py` checks the RLS rules statically in CI without a
database.

```bash
psql -d scratch -f database/schema.sql && psql -d scratch -f database/rls-demo.sql
python -m pytest -q database
```
