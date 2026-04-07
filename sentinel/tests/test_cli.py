import json

from typer.testing import CliRunner

from sentinel.cli import app

runner = CliRunner()


def test_scan_status_and_report_flow(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    sample_report = {
        "timestamp": "2026-04-07T07:00:00-04:00",
        "score": 92,
        "classification": "Strong",
        "modules": [
            {
                "module": "firewall",
                "status": "ok",
                "score_impact": 0,
                "findings": [],
                "recommendations": [],
            }
        ],
    }

    monkeypatch.setattr("sentinel.cli.run_scan", lambda progress_callback=None: sample_report)

    scan_result = runner.invoke(app, ["scan"])
    assert scan_result.exit_code == 0
    assert "Report saved to" in scan_result.output
    assert "[+] Firewall Check" not in scan_result.output

    status_result = runner.invoke(app, ["status"])
    assert status_result.exit_code == 0
    assert "Security Score: 92/100" in status_result.output

    report_result = runner.invoke(app, ["report"])
    assert report_result.exit_code == 0
    assert json.loads(report_result.output) == sample_report


def test_status_requires_existing_report(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    result = runner.invoke(app, ["status"])

    assert result.exit_code == 1
    assert "python -m sentinel scan" in result.output


def test_scan_verbose_shows_per_module_details(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    sample_report = {
        "timestamp": "2026-04-07T07:00:00-04:00",
        "score": 85,
        "classification": "Good",
        "modules": [
            {
                "module": "firewall",
                "status": "ok",
                "score_impact": 0,
                "findings": [],
                "recommendations": [],
            },
            {
                "module": "ssh_audit",
                "status": "warning",
                "score_impact": -10,
                "findings": ["SSH password authentication is enabled"],
                "recommendations": ["Disable SSH password authentication"],
            },
        ],
    }

    monkeypatch.setattr("sentinel.cli.run_scan", lambda progress_callback=None: sample_report)

    result = runner.invoke(app, ["scan", "--verbose"])

    assert result.exit_code == 0
    assert "[+] Firewall Check" in result.output
    assert "    Status: OK" in result.output
    assert "      - No findings detected" in result.output
    assert "[+] SSH Audit Check" in result.output
    assert "    Status: WARNING" in result.output
    assert "      - SSH password authentication is enabled" in result.output
    assert "Security Score: 85/100" in result.output
    assert "Report saved to" in result.output


def test_scan_json_prints_only_json(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    sample_report = {
        "timestamp": "2026-04-07T07:00:00-04:00",
        "score": 92,
        "classification": "Strong",
        "modules": [
            {
                "module": "firewall",
                "status": "ok",
                "score_impact": 0,
                "findings": [],
                "recommendations": [],
            }
        ],
    }

    monkeypatch.setattr("sentinel.cli.run_scan", lambda progress_callback=None: sample_report)

    result = runner.invoke(app, ["scan", "--json"])

    assert result.exit_code == 0
    assert json.loads(result.output) == sample_report
    assert "Report saved to" not in result.output
    assert "Security Score:" not in result.output


def test_scan_rejects_verbose_and_json_together(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    result = runner.invoke(app, ["scan", "--verbose", "--json"])

    assert result.exit_code != 0
    assert "--verbose cannot be used with --json" in result.output
