"""Authentication log checks for failed SSH activity."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from sentinel.utils import command_available, run_command

FAILED_MARKERS = ("Failed password", "Invalid user", "authentication failure")
AUTH_LOG_PATH = Path("/var/log/auth.log")


def run() -> dict[str, object]:
    """Count recent failed SSH logins from auth.log or journalctl."""

    result: dict[str, object] = {
        "module": "auth_logs",
        "status": "ok",
        "score_impact": 0,
        "findings": [],
        "recommendations": [],
    }

    now = datetime.now().astimezone()
    auth_log_count = _count_auth_log_failures(now)
    if auth_log_count is not None:
        return _build_result(auth_log_count, "auth.log", result)

    journal_count = _count_journal_failures()
    if journal_count is not None:
        return _build_result(journal_count, "journalctl", result)

    result["status"] = "warning"
    result["score_impact"] = -5
    result["findings"] = ["Unable to read authentication logs for failed SSH attempts"]
    result["recommendations"] = ["Grant log access or run Sentinel with sufficient privileges to audit SSH failures"]
    return result


def _build_result(count: int, source: str, result: dict[str, object]) -> dict[str, object]:
    if count > 10:
        result["status"] = "warning"
        result["score_impact"] = -15
        result["findings"] = [f"Detected {count} failed SSH login attempts in the last 24 hours via {source}"]
        result["recommendations"] = ["Investigate SSH brute-force activity and tighten access controls"]
    return result


def _count_auth_log_failures(now: datetime) -> int | None:
    if not AUTH_LOG_PATH.exists():
        return None

    try:
        handle = AUTH_LOG_PATH.open("r", encoding="utf-8", errors="ignore")
    except OSError:
        return None

    threshold = now - timedelta(hours=24)
    count = 0
    current_year = now.year

    with handle:
        for line in handle:
            if not any(marker in line for marker in FAILED_MARKERS):
                continue
            timestamp = _parse_auth_log_timestamp(line, current_year, now.tzinfo)
            if timestamp is None:
                continue
            if timestamp > now + timedelta(minutes=5):
                timestamp = timestamp.replace(year=current_year - 1)
            if threshold <= timestamp <= now:
                count += 1

    return count


def _parse_auth_log_timestamp(line: str, year: int, tzinfo) -> datetime | None:
    if len(line) < 15:
        return None

    snippet = line[:15]
    try:
        parsed = datetime.strptime(f"{year} {snippet}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None

    return parsed.replace(tzinfo=tzinfo)


def _count_journal_failures() -> int | None:
    if not command_available("journalctl"):
        return None

    command_result = run_command(
        ["journalctl", "--since", "24 hours ago", "--no-pager", "-o", "short-iso"],
        timeout=20,
    )
    if not command_result.succeeded:
        return None

    count = 0
    for line in command_result.stdout.splitlines():
        if "sshd" not in line:
            continue
        if any(marker in line for marker in FAILED_MARKERS):
            count += 1
    return count
