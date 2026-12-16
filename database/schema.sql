-- Generic multi-tenant Postgres schema with row-level security (RLS). Synthetic sample for the portfolio.
-- Pattern: the application connects as a NON-owner role (app_user), sets the tenant for each transaction with
--   SELECT set_config('app.tenant_id', '<uuid>', true);
-- and RLS policies scope every read and write to that tenant. FORCE ROW LEVEL SECURITY makes the policies apply to
-- the table owner too, so a migration bug cannot quietly bypass them. No real data, hosts or credentials.

CREATE SCHEMA IF NOT EXISTS app;

-- Roles (passwords are set outside this file, from a secret manager).
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN CREATE ROLE app_user NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_auditor') THEN CREATE ROLE app_auditor NOLOGIN; END IF;
END $$;

-- The current tenant, or NULL when none is set (NULL matches no row, so "forgot to set it" fails closed).
CREATE OR REPLACE FUNCTION app.current_tenant() RETURNS uuid
LANGUAGE sql STABLE AS $$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE TABLE app.tenants (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app.leads (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE DEFAULT app.current_tenant(),
  name        text NOT NULL CHECK (length(name) <= 80),
  email       text CHECK (length(email) <= 120),
  phone       text CHECK (length(phone) <= 30),
  message     text CHECK (length(message) <= 1000),
  source      text CHECK (length(source) <= 40),
  flagged     boolean NOT NULL DEFAULT false,      -- instruction-like text found: a person reviews before any AI step
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX leads_tenant_created ON app.leads (tenant_id, created_at DESC);

CREATE TABLE app.documents (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE DEFAULT app.current_tenant(),
  title       text NOT NULL,
  sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  quarantined boolean NOT NULL DEFAULT false,      -- set by ingestion when hidden or instruction-like text is found
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app.chunks (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id   uuid NOT NULL DEFAULT app.current_tenant(),
  document_id uuid NOT NULL REFERENCES app.documents(id) ON DELETE CASCADE,
  n           int  NOT NULL,
  body        text NOT NULL,
  -- embedding vector(1536)  -- with the pgvector extension; RLS applies to similarity search the same way
  UNIQUE (document_id, n)
);

-- Append-only audit log: who decided what, never the payload text (only its hash).
CREATE TABLE app.audit_log (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id      uuid NOT NULL DEFAULT app.current_tenant(),
  actor          text NOT NULL,
  action         text NOT NULL CHECK (action IN ('approve', 'edit', 'reject', 'escalate', 'disable')),
  subject        text NOT NULL,
  payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
  at             timestamptz NOT NULL DEFAULT now()
);

-- ---------- Row-level security ----------
ALTER TABLE app.tenants   ENABLE ROW LEVEL SECURITY;  ALTER TABLE app.tenants   FORCE ROW LEVEL SECURITY;
ALTER TABLE app.leads     ENABLE ROW LEVEL SECURITY;  ALTER TABLE app.leads     FORCE ROW LEVEL SECURITY;
ALTER TABLE app.documents ENABLE ROW LEVEL SECURITY;  ALTER TABLE app.documents FORCE ROW LEVEL SECURITY;
ALTER TABLE app.chunks    ENABLE ROW LEVEL SECURITY;  ALTER TABLE app.chunks    FORCE ROW LEVEL SECURITY;
ALTER TABLE app.audit_log ENABLE ROW LEVEL SECURITY;  ALTER TABLE app.audit_log FORCE ROW LEVEL SECURITY;

CREATE POLICY tenants_self ON app.tenants FOR SELECT TO app_user USING (id = app.current_tenant());

CREATE POLICY leads_tenant ON app.leads FOR ALL TO app_user
  USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant());

CREATE POLICY documents_tenant ON app.documents FOR ALL TO app_user
  USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant());

-- Retrieval never returns chunks of a quarantined document, even inside the right tenant.
CREATE POLICY chunks_tenant ON app.chunks FOR SELECT TO app_user
  USING (tenant_id = app.current_tenant()
         AND NOT EXISTS (SELECT 1 FROM app.documents d WHERE d.id = document_id AND d.quarantined));
CREATE POLICY chunks_insert ON app.chunks FOR INSERT TO app_user WITH CHECK (tenant_id = app.current_tenant());

-- Audit log: the app may only add rows for its tenant; nobody updates or deletes through the app role.
CREATE POLICY audit_insert ON app.audit_log FOR INSERT TO app_user WITH CHECK (tenant_id = app.current_tenant());
CREATE POLICY audit_read   ON app.audit_log FOR SELECT TO app_user, app_auditor USING (tenant_id = app.current_tenant());

-- ---------- Grants (least privilege) ----------
REVOKE ALL ON ALL TABLES IN SCHEMA app FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO app_user, app_auditor;
GRANT SELECT ON app.tenants TO app_user;
GRANT SELECT, INSERT, UPDATE ON app.leads, app.documents TO app_user;
GRANT SELECT, INSERT ON app.chunks, app.audit_log TO app_user;
GRANT SELECT ON app.audit_log TO app_auditor;
