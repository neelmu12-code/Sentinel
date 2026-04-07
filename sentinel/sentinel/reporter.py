"""Report generation, persistence, and rendering helpers."""

from __future__ import annotations

import json
from typing import Any

from sentinel.scorer import calculate_score, classify_score
from sentinel.utils import get_latest_report_path, now_iso, read_json_file, unique, write_json_file

REQUIRED_REPORT_FIELDS = {"timestamp", "score", "classification", "modules"}
STATUS_LABELS = {
    "ok": "OK",
    "warning": "WARNING",
    "error": "FAIL",
    "fail": "FAIL",
}


def build_report(modules: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the canonical report structure for a completed scan."""

    score = calculate_score(modules)
    return {
        "timestamp": now_iso(),
        "score": score,
        "classification": classify_score(score),
        "modules": modules,
    }


def save_report(report: dict[str, Any]) -> bool:
    """Save a scan report to the default data path."""

    return write_json_file(get_latest_report_path(), report)


def load_latest_report() -> dict[str, Any] | None:
    """Load the latest saved report when a valid one exists."""

    report = read_json_file(get_latest_report_path())
    if report is None:
        return None
    if not REQUIRED_REPORT_FIELDS.issubset(report):
        return None
    if not isinstance(report.get("modules"), list):
        return None
    return report


def collect_warnings(report: dict[str, Any]) -> list[str]:
    """Aggregate warning and error findings across modules."""

    warnings: list[str] = []
    for module in report.get("modules", []):
        if module.get("status") in {"warning", "error"}:
            warnings.extend(str(item) for item in module.get("findings", []))
    return unique(warnings)


def collect_recommendations(report: dict[str, Any]) -> list[str]:
    """Aggregate recommendations for non-passing modules."""

    recommendations: list[str] = []
    for module in report.get("modules", []):
        if module.get("status") in {"warning", "error"}:
            recommendations.extend(str(item) for item in module.get("recommendations", []))
    return unique(recommendations)


def render_summary(report: dict[str, Any]) -> str:
    """Return a human-readable summary for scan and status output."""

    lines = [
        f"Security Score: {report['score']}/100",
        f"Classification: {report['classification']}",
        "",
        "Warnings:",
    ]

    warnings = collect_warnings(report)
    if warnings:
        lines.extend(f"- {item}" for item in warnings)
    else:
        lines.append("- No warnings detected")

    lines.extend(["", "Recommendations:"])
    recommendations = collect_recommendations(report)
    if recommendations:
        lines.extend(f"- {item}" for item in recommendations)
    else:
        lines.append("- No remediation required")

    return "\n".join(lines)


def render_detailed_modules(report: dict[str, Any]) -> str:
    """Return a detailed per-module view for verbose scan output."""

    rendered_modules = [
        _render_module_details(module)
        for module in report.get("modules", [])
        if isinstance(module, dict)
    ]
    return "\n\n".join(rendered_modules)


def render_status(report: dict[str, Any]) -> str:
    """Return a concise status view for the latest scan."""

    return "\n".join([
        f"Last Scan: {report['timestamp']}",
        render_summary(report),
    ])


def render_report_json(report: dict[str, Any]) -> str:
    """Return the saved report as formatted JSON."""

    return json.dumps(report, indent=2)


def _render_module_details(module: dict[str, Any]) -> str:
    findings = [str(item) for item in module.get("findings", [])] or ["No findings detected"]
    recommendations = [str(item) for item in module.get("recommendations", [])] or ["No recommendations"]
    lines = [
        f"[+] {_format_module_heading(str(module.get('module', 'unknown')))}",
        f"    Status: {_format_status_label(str(module.get('status', 'unknown')))}",
        "    Findings:",
    ]
    lines.extend(f"      - {item}" for item in findings)
    lines.append("    Recommendations:")
    lines.extend(f"      - {item}" for item in recommendations)
    return "\n".join(lines)


def _format_module_heading(module_name: str) -> str:
    words = module_name.replace("_", " ").split()
    formatted_words = [word.upper() if word.lower() == "ssh" else word.capitalize() for word in words]
    heading = " ".join(formatted_words) or "Unknown Module"
    if not heading.endswith("Check"):
        heading = f"{heading} Check"
    return heading


def _format_status_label(status: str) -> str:
    normalized = status.strip().lower()
    return STATUS_LABELS.get(normalized, normalized.upper() or "UNKNOWN")
