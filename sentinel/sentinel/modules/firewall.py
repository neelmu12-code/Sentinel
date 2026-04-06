"""Firewall posture checks."""

from __future__ import annotations

from sentinel.utils import command_available, run_command


def run() -> dict[str, object]:
    """Check whether UFW is installed and active."""

    result: dict[str, object] = {
        "module": "firewall",
        "status": "ok",
        "score_impact": 0,
        "findings": [],
        "recommendations": [],
    }

    if not command_available("ufw"):
        result["status"] = "warning"
        result["score_impact"] = -5
        result["findings"] = ["UFW is not installed"]
        result["recommendations"] = ["Install and enable UFW, or document an alternative host firewall"]
        return result

    command_result = run_command(["ufw", "status"])
    if not command_result.succeeded:
        result["status"] = "warning"
        result["score_impact"] = -5
        result["findings"] = ["Unable to determine UFW status"]
        result["recommendations"] = ["Run `ufw status` with sufficient privileges and verify the firewall state"]
        return result

    if "Status: active" in command_result.stdout:
        return result

    result["status"] = "warning"
    result["score_impact"] = -15
    result["findings"] = ["Firewall is disabled"]
    result["recommendations"] = ["Enable UFW and define explicit inbound rules"]
    return result
