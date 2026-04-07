import stat
from pathlib import Path

from sentinel.utils import get_app_data_dir, get_latest_report_path, run_command, write_json_file


def test_get_app_data_dir_uses_absolute_xdg_path(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))

    assert get_app_data_dir() == tmp_path / "xdg-data" / "sentinel"
    assert get_latest_report_path() == tmp_path / "xdg-data" / "sentinel" / "latest_report.json"


def test_get_app_data_dir_rejects_relative_xdg_path(monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", "relative/path")

    expected = Path.home() / ".local" / "share" / "sentinel"
    assert get_app_data_dir() == expected


def test_write_json_file_is_atomic_and_private(tmp_path):
    target = tmp_path / "sentinel" / "latest_report.json"

    assert write_json_file(target, {"score": 100}) is True
    assert target.exists()
    assert target.read_text(encoding="utf-8").endswith("\n")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_run_command_handles_missing_binary():
    result = run_command(["sentinel-command-that-does-not-exist"])

    assert result.succeeded is False
    assert result.returncode is None
    assert result.error == "Command not found: sentinel-command-that-does-not-exist"
