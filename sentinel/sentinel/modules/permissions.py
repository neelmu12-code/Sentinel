"""Filesystem permission checks."""

from __future__ import annotations

import os
from pathlib import Path
import stat

from sentinel.utils import format_mode, unique

SYSTEM_PATHS = (Path("/etc"), Path("/usr/bin"))


def run() -> dict[str, object]:
    """Audit sensitive filesystem permissions."""

    result: dict[str, object] = {
        "module": "permissions",
        "status": "ok",
        "score_impact": 0,
        "findings": [],
        "recommendations": [],
    }

    findings: list[str] = []
    recommendations: list[str] = []
    score_impact = 0

    world_writable_count, samples = _find_world_writable_files(SYSTEM_PATHS)
    if world_writable_count:
        findings.append(f"Found {world_writable_count} world-writable files under /etc or /usr/bin")
        findings.extend(f"World-writable file: {sample}" for sample in samples)
        recommendations.append("Remove world-writable permissions from system files")
        score_impact -= min(15, 5 + world_writable_count)

    ssh_issues = _check_ssh_permissions()
    if ssh_issues:
        findings.extend(ssh_issues)
        recommendations.append("Restrict ~/.ssh permissions to the account owner")
        score_impact -= 10

    sudoers_issue = _check_sudoers_permissions()
    if sudoers_issue:
        findings.append(sudoers_issue)
        recommendations.append("Set /etc/sudoers permissions to 0440")
        score_impact -= 10

    if findings:
        result["status"] = "warning"
        result["score_impact"] = max(score_impact, -25)
        result["findings"] = unique(findings)
        result["recommendations"] = unique(recommendations)

    return result


def _find_world_writable_files(paths: tuple[Path, ...], sample_limit: int = 8) -> tuple[int, list[str]]:
    count = 0
    samples: list[str] = []

    for root in paths:
        if not root.exists():
            continue
        for current_root, dirnames, filenames in os.walk(root, onerror=lambda _error: None):
            dirnames[:] = [name for name in dirnames if not Path(current_root, name).is_symlink()]
            for filename in filenames:
                candidate = Path(current_root, filename)
                if candidate.is_symlink():
                    continue
                try:
                    mode = candidate.stat().st_mode
                except OSError:
                    continue
                if stat.S_ISREG(mode) and mode & stat.S_IWOTH:
                    count += 1
                    if len(samples) < sample_limit:
                        samples.append(str(candidate))

    return count, samples


def _check_ssh_permissions() -> list[str]:
    findings: list[str] = []
    ssh_dir = Path.home() / ".ssh"
    if not ssh_dir.exists():
        return findings

    try:
        ssh_mode = ssh_dir.stat().st_mode & 0o777
    except OSError:
        return ["Unable to inspect ~/.ssh permissions"]

    if ssh_mode & 0o077:
        findings.append(f"~/.ssh permissions are too open ({format_mode(ssh_dir)})")

    for key_file in sorted(ssh_dir.glob("id_*")):
        if key_file.name.endswith(".pub") or not key_file.is_file():
            continue
        try:
            mode = key_file.stat().st_mode & 0o777
        except OSError:
            continue
        if mode & 0o177:
            findings.append(f"Private key {key_file} permissions are too open ({format(mode, '04o')})")

    for candidate_name in ("authorized_keys", "config"):
        candidate = ssh_dir / candidate_name
        if not candidate.exists() or not candidate.is_file():
            continue
        try:
            mode = candidate.stat().st_mode & 0o777
        except OSError:
            continue
        if mode & 0o022:
            findings.append(f"{candidate} is writable by group or others ({format(mode, '04o')})")

    return findings


def _check_sudoers_permissions() -> str | None:
    sudoers = Path("/etc/sudoers")
    if not sudoers.exists():
        return None

    try:
        mode = sudoers.stat().st_mode & 0o777
    except OSError:
        return "Unable to inspect /etc/sudoers permissions"

    if mode != 0o440:
        return f"/etc/sudoers permissions are {format(mode, '04o')} instead of 0440"
    return None
