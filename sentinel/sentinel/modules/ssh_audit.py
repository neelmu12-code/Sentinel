"""OpenSSH daemon configuration checks."""

from __future__ import annotations

from glob import glob
from pathlib import Path
import shlex

TARGET_KEYS = {"permitrootlogin", "passwordauthentication"}


def run() -> dict[str, object]:
    """Audit sshd_config for high-risk authentication settings."""

    result: dict[str, object] = {
        "module": "ssh_audit",
        "status": "ok",
        "score_impact": 0,
        "findings": [],
        "recommendations": [],
    }

    config_path = Path("/etc/ssh/sshd_config")
    if not config_path.exists():
        return result

    settings: dict[str, str] = {}
    errors: list[str] = []
    _load_config(config_path, settings, set(), errors)

    if errors:
        result["status"] = "warning"
        result["score_impact"] = -5
        result["findings"] = ["Unable to fully parse SSH server configuration"]
        result["recommendations"] = ["Review /etc/ssh/sshd_config and included files manually"]
        return result

    findings: list[str] = []
    recommendations: list[str] = []
    score_impact = 0

    if settings.get("permitrootlogin", "").lower() == "yes":
        findings.append("PermitRootLogin is enabled")
        recommendations.append("Disable root login in SSH")
        score_impact -= 15

    if settings.get("passwordauthentication", "").lower() == "yes":
        findings.append("SSH password authentication is enabled")
        recommendations.append("Disable SSH password authentication")
        score_impact -= 10

    if findings:
        result["status"] = "warning"
        result["score_impact"] = score_impact
        result["findings"] = findings
        result["recommendations"] = recommendations

    return result


def _load_config(
    path: Path,
    settings: dict[str, str],
    visited: set[Path],
    errors: list[str],
) -> None:
    resolved = path.resolve()
    if resolved in visited or not path.exists():
        return
    visited.add(resolved)

    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as exc:
        errors.append(str(exc))
        return

    for raw_line in lines:
        try:
            parts = shlex.split(raw_line, comments=True, posix=True)
        except ValueError as exc:
            errors.append(str(exc))
            continue

        if not parts:
            continue

        directive = parts[0].lower()
        values = parts[1:]
        if directive == "match":
            break
        if directive == "include":
            for pattern in values:
                for candidate in sorted(glob(_expand_pattern(path, pattern))):
                    _load_config(Path(candidate), settings, visited, errors)
            continue
        if directive in TARGET_KEYS and values and directive not in settings:
            settings[directive] = values[0]


def _expand_pattern(base_file: Path, pattern: str) -> str:
    if pattern.startswith("/"):
        return pattern
    return str((base_file.parent / pattern).resolve())
