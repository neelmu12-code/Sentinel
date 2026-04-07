from pathlib import Path

from sentinel.modules import auth_logs


def test_auth_logs_warns_when_no_sources_are_available(monkeypatch, tmp_path):
    monkeypatch.setattr(auth_logs, "AUTH_LOG_PATH", tmp_path / "missing-auth.log")
    monkeypatch.setattr(auth_logs, "command_available", lambda command: False)

    result = auth_logs.run()

    assert result["status"] == "warning"
    assert result["score_impact"] == -5
    assert result["findings"] == ["Unable to read authentication logs for failed SSH attempts"]
