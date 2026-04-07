"""Utility helpers shared across Sentinel components."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any, Sequence

APP_NAME = "sentinel"
REPORT_FILENAME = "latest_report.json"


def _default_data_home() -> Path:
    return Path.home() / ".local" / "share"


def get_app_data_dir() -> Path:
    """Return Sentinel's user-writable data directory."""

    xdg_data_home = os.environ.get("XDG_DATA_HOME")
    if xdg_data_home:
        base_dir = Path(xdg_data_home).expanduser()
        if not base_dir.is_absolute():
            base_dir = _default_data_home()
    else:
        base_dir = _default_data_home()

    return base_dir / APP_NAME


def get_latest_report_path() -> Path:
    """Return the canonical location for the latest JSON report."""

    return get_app_data_dir() / REPORT_FILENAME


@dataclass(frozen=True)
class CommandResult:
    """Normalized subprocess execution result."""

    command: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    error: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.returncode == 0 and self.error is None


def now_iso() -> str:
    """Return the current local timestamp as an ISO 8601 string."""

    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def command_available(command: str) -> bool:
    """Return True when a command is available on the current PATH."""

    return shutil.which(command) is not None


def run_command(command: Sequence[str], timeout: int = 15) -> CommandResult:
    """Run a subprocess safely without raising to callers."""

    try:
        completed = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError:
        return CommandResult(tuple(command), None, "", "", error=f"Command not found: {command[0]}")
    except PermissionError as exc:
        return CommandResult(tuple(command), None, "", "", error=str(exc))
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            tuple(command),
            None,
            exc.stdout or "",
            exc.stderr or "",
            error=f"Command timed out after {timeout} seconds",
        )
    except OSError as exc:
        return CommandResult(tuple(command), None, "", "", error=str(exc))

    return CommandResult(
        tuple(command),
        completed.returncode,
        completed.stdout.strip(),
        completed.stderr.strip(),
        error=None,
    )


def read_text_file(path: Path) -> str | None:
    """Read a UTF-8 text file and return None on failure."""

    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def read_json_file(path: Path) -> dict[str, Any] | None:
    """Read a JSON object from disk and return None when unavailable."""

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    return data if isinstance(data, dict) else None


def write_json_file(path: Path, payload: dict[str, Any]) -> bool:
    """Persist a JSON object to disk."""

    temp_path: Path | None = None

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(payload, indent=2) + "\n"
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            os.chmod(temp_path, 0o600)
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temp_path, path)
    except OSError:
        if temp_path is not None:
            try:
                temp_path.unlink()
            except OSError:
                pass
        return False

    return True


def unique(items: Sequence[str]) -> list[str]:
    """Preserve order while removing duplicate strings."""

    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            ordered.append(item)
            seen.add(item)
    return ordered


def split_host_port(endpoint: str) -> tuple[str, int | None]:
    """Split an ss-style local address into host and integer port."""

    cleaned = endpoint.strip()
    if not cleaned:
        return "", None

    if cleaned.startswith("[") and "]" in cleaned:
        host, remainder = cleaned[1:].split("]", maxsplit=1)
        port_text = remainder.removeprefix(":")
    elif ":" in cleaned:
        host, port_text = cleaned.rsplit(":", maxsplit=1)
    else:
        return cleaned, None

    try:
        port = int(port_text)
    except ValueError:
        port = None

    return host or "*", port


def format_mode(path: Path) -> str:
    """Return a file mode as a four-digit octal string."""

    return format(path.stat().st_mode & 0o777, "04o")
