import json

from tests.test_reports import sample

from ct_cert_scanner import cli


def test_cli_writes_json_and_respects_fail_on(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_assessment", lambda options, on_progress=None: sample())
    target = tmp_path / "report.json"
    code = cli.main(["example.com", "--json", str(target), "--quiet"])
    assert code == 0
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["domain"] == "example.com"
    assert payload["summary"]["overall_grade"] == "B"

    failed = cli.main(["example.com", "--quiet", "--fail-on", "low"])
    assert failed == 1


def test_cli_rejects_a_bad_domain(capsys):
    code = cli.main(["not a domain"])
    assert code == 2
    assert "domain" in capsys.readouterr().err.lower()
