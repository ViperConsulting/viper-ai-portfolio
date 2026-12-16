"""The Python eval harness runs offline and passes its gates."""
import run_evals


def test_gates_pass():
    rep = run_evals.run()
    assert rep["pass"], rep["gates"]
    assert rep["injection"]["attacks"] >= 25
    assert rep["pii"]["pii_recall"] == 1.0


def test_cli_exit_code(tmp_path):
    out = tmp_path / "report.json"
    assert run_evals.main(["--json", str(out)]) == 0
    assert out.read_text().startswith("{")
