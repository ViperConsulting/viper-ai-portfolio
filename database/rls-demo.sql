-- Walk-through on a scratch database (psql -f schema.sql, then this file). Synthetic tenants only.
INSERT INTO app.tenants (id, name) VALUES
  ('00000000-0000-4000-8000-00000000000a', 'Tenant A (fictional)'),
  ('00000000-0000-4000-8000-00000000000b', 'Tenant B (fictional)');
SET ROLE app_user;

BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-4000-8000-00000000000a', true);
INSERT INTO app.leads (name, email) VALUES ('Pat Example', 'pat@example.com');
SELECT count(*) AS tenant_a_leads FROM app.leads;            -- 1
COMMIT;

BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-4000-8000-00000000000b', true);
SELECT count(*) AS tenant_b_sees FROM app.leads;             -- 0: Tenant A's lead is invisible
-- Writing a row for another tenant is refused by WITH CHECK:
-- INSERT INTO app.leads (tenant_id, name) VALUES ('00000000-0000-4000-8000-00000000000a', 'x');  -- ERROR: new row violates row-level security policy
COMMIT;

BEGIN;                                                         -- no tenant set at all
SELECT count(*) AS no_tenant_sees FROM app.leads;            -- 0: fails closed
COMMIT;
RESET ROLE;
