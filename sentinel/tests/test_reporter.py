from sentinel.reporter import build_report, load_latest_report, save_report


def test_save_and_load_report_round_trip(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    report = build_report(
        [
            {
                "module": "firewall",
                "status": "warning",
                "score_impact": -5,
                "findings": ["Firewall inactive"],
                "recommendations": ["Enable a host firewall"],
            }
        ]
    )

    assert save_report(report) is True
    assert load_latest_report() == report


def test_load_latest_report_rejects_invalid_payload(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    report_path = tmp_path / "sentinel" / "latest_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text('{"score": 100}\n', encoding="utf-8")

    assert load_latest_report() is None
