from sentinel.modules import firewall
from sentinel.utils import CommandResult


def test_firewall_accepts_firewalld_as_active(monkeypatch):
    def fake_available(command: str) -> bool:
        return command == "firewall-cmd"

    def fake_run(command, timeout=15):
        assert timeout == 15
        if command == ["firewall-cmd", "--state"]:
            return CommandResult(tuple(command), 0, "running", "")
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(firewall, "command_available", fake_available)
    monkeypatch.setattr(firewall, "run_command", fake_run)

    result = firewall.run()

    assert result["status"] == "ok"
    assert result["findings"] == []


def test_firewall_warns_when_no_supported_firewall_is_detected(monkeypatch):
    monkeypatch.setattr(firewall, "command_available", lambda command: False)

    result = firewall.run()

    assert result["status"] == "warning"
    assert "No supported host firewall detected" in result["findings"][0]
