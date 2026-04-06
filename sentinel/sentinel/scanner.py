"""Scan orchestration for Sentinel."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from sentinel.modules import auth_logs, firewall, permissions, ports, ssh_audit
from sentinel.reporter import build_report

ProgressCallback = Callable[[str], None]


@dataclass(frozen=True)
class AuditModule:
    """Metadata for an individual audit module."""

    name: str
    progress_message: str
    runner: Callable[[], dict[str, object]]


MODULES: tuple[AuditModule, ...] = (
    AuditModule("firewall", "Checking firewall...", firewall.run),
    AuditModule("ssh_audit", "Checking SSH configuration...", ssh_audit.run),
    AuditModule("ports", "Checking open ports...", ports.run),
    AuditModule("auth_logs", "Reviewing authentication logs...", auth_logs.run),
    AuditModule("permissions", "Checking file permissions...", permissions.run),
)


def run_scan(progress_callback: ProgressCallback | None = None) -> dict[str, Any]:
    """Run all audit modules and return a complete report."""

    results: list[dict[str, Any]] = []

    for module in MODULES:
        if progress_callback is not None:
            progress_callback(module.progress_message)

        try:
            raw_result = module.runner()
        except Exception as exc:  # pragma: no cover - defensive path
            raw_result = {
                "module": module.name,
                "status": "error",
                "score_impact": -10,
                "findings": [f"{module.name} check failed: {exc}"],
                "recommendations": ["Review module execution errors and rerun the scan"],
            }

        results.append(_normalize_result(module.name, raw_result))

    return build_report(results)


def _normalize_result(module_name: str, result: dict[str, object]) -> dict[str, Any]:
    normalized = {
        "module": str(result.get("module", module_name)),
        "status": str(result.get("status", "warning")),
        "score_impact": int(result.get("score_impact", 0)),
        "findings": [str(item) for item in result.get("findings", [])],
        "recommendations": [str(item) for item in result.get("recommendations", [])],
    }
    return normalized
