"""Static checks on schema.sql (no database needed): every table has RLS enabled AND forced, and at least one policy."""
import pathlib
import re

SQL = (pathlib.Path(__file__).parent / "schema.sql").read_text(encoding="utf-8")
TABLES = re.findall(r"CREATE TABLE (app\.\w+)", SQL)


def test_tables_found():
    assert set(TABLES) == {"app.tenants", "app.leads", "app.documents", "app.chunks", "app.audit_log"}


def test_rls_enabled_forced_and_policied():
    for t in TABLES:
        assert re.search(rf"ALTER TABLE {re.escape(t)}\s+ENABLE ROW LEVEL SECURITY", SQL), t
        assert re.search(rf"ALTER TABLE {re.escape(t)}\s+FORCE ROW LEVEL SECURITY", SQL), t
        assert re.search(rf"CREATE POLICY \w+ ON {re.escape(t)}\b", SQL), t


def test_no_update_or_delete_on_audit_log_and_no_public_grants():
    assert not re.search(r"GRANT[^;]*(UPDATE|DELETE)[^;]*app\.audit_log", SQL)
    assert "REVOKE ALL ON ALL TABLES IN SCHEMA app FROM PUBLIC" in SQL
    assert "PASSWORD" not in SQL.upper().replace("PASSWORDS ARE SET OUTSIDE", "")
