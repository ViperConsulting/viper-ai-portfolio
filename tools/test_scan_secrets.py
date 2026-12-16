"""Tests for scan_secrets.py. Every planted value is assembled from pieces at run time, so the files in this
repository stay clean, and the last test makes the clean scan of the whole repository part of the test suite."""
from pathlib import Path

import scan_secrets

J = "".join
ROOT = Path(__file__).resolve().parent.parent


def plant(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return scan_secrets.scan(tmp_path)


def rules(rep):
    return {f["rule"] for f in rep["findings"]}


def test_provider_keys_and_tokens(tmp_path):
    text = "\n".join([
        J(["key = ", "sk", "-ant-", "api03-", "A" * 24]),
        J(["stripe ", "sk", "_live_", "51ABCdef0123456789"]),
        J(["AK", "IA", "ABCDEFGHIJKLMNOP"]),
        J(["gh", "p_", "a" * 36]),
        J(["xo", "xb-", "1234567890-abcdef"]),
        J(["ey", "JhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjMifQ", ".", "abcdefghijKLMN"]),
        J(["Authorization: Bear", "er ", "abcdEFGH1234567890xyz"]),
        J(["-----BEGIN ", "RSA PRIVATE KEY-----"]),
    ])
    r = rules(plant(tmp_path, "app/config.js", text))
    assert {"anthropic-key", "stripe-key", "aws-access-key", "github-token", "slack-token", "jwt", "bearer-token", "private-key"} <= r


def test_literal_assignments_but_not_env_references(tmp_path):
    bad = J(['pass', 'word = "', 'Hunter2Hunter2', '"'])
    good = 'password = os.environ["DB_PASSWORD"]\napi_key: "${API_KEY}"\nwebhook_url = "$env.NOTIFY_URL"'
    assert "literal-password" in rules(plant(tmp_path, "a.py", bad))
    assert not plant(tmp_path / "g", "g.py", good)["findings"]


def test_org_data_hosts_ids_and_contacts(tmp_path):
    text = "\n".join([
        J(["ops", "@", "viperconsulting", ".ai"]),
        J(["call 703", "-555-", "2368"]),
        J(["host 10.", "0.4.12"]),
        J(["account ", "0123456789abcdef", "0123456789abcdef"]),
        J(["db ", "1a2b3c4d-", "1a2b-4c3d-8e9f-", "0a1b2c3d4e5f"]),
        J(["https://", "n8n.", "acme-internal.io", "/webhook/", "abc123"]),
        J(["fetch('https://api.", "viperconsulting", ".ai/v1')"]),
    ])
    r = rules(plant(tmp_path, "src/x.mjs", text))
    assert {"email", "phone", "ip-address", "account-id-hex32", "uuid-id", "webhook-url", "infra-host", "org-host-in-code"} <= r


def test_safe_values_pass(tmp_path):
    text = "\n".join([
        "mail pat@example.com or ops@example.org",
        "call 202-555-0147",
        "server 192.0.2.10, local 127.0.0.1",
        "tenant 00000000-0000-4000-8000-00000000000a",
        "version 1.14.0 on 2026-12-15, order 1234567890123456",
    ])
    assert plant(tmp_path, "ok.py", text)["findings"] == []


def test_markdown_rules(tmp_path):
    org = J(["viperconsulting", ".ai"])
    contact = J(["sales", "@", "dmvgovsolutions", ".com"])
    rep = plant(tmp_path, "README.md", f"Product page https://{org}/viper-pubpro\nContact {contact}\n")
    assert rep["findings"] == [], "public marketing links and the README contact are allowed in Markdown"
    rep = plant(tmp_path / "b", "docs/x.md", f"See https://{org}/hq for staff")
    assert "admin-url" in rules(rep)
    rep = plant(tmp_path / "c", "docs/y.md", f"write to {contact}")
    assert "email" in rules(rep), "the contact address is allowed only on the README front page"


def test_env_file_and_allow_marker(tmp_path):
    (tmp_path / ".env").write_text("X=1\n")
    (tmp_path / "n.py").write_text(J(["ip = '10.1", ".2.3'  # scan:allow documented test value\n"]))
    rep = scan_secrets.scan(tmp_path)
    assert rules(rep) == {"env-file-present"} and rep["allowed_lines"] == 1


def test_this_repository_scans_clean():
    rep = scan_secrets.scan(ROOT)
    assert rep["findings"] == [], rep["findings"][:10]
