"""Firewall posture checks."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.utils import command_available, run_command


@dataclass(frozen=True)
class FirewallCheck:
    name: str
    active: bool
    finding: str
    recommendation: str


def run() -> dict[str, object]:
    """Check whether a supported host firewall is installed and active."""

    result: dict[str, object] = {
        "module": "firewall",
        "status": "ok",
        "score_impact": 0,
        "findings": [],
        "recommendations": [],
    }

    for checker in (_check_ufw, _check_firewalld, _check_nftables):
        check = checker()
        if check is None:
            continue
        if check.active:
            return result
        result["status"] = "warning"
        result["score_impact"] = -5
        result["findings"] = [check.finding]
        result["recommendations"] = [check.recommendation]
        return result

    result["status"] = "warning"
    result["score_impact"] = -5
    result["findings"] = ["No supported host firewall detected (checked UFW, firewalld, and nftables)"]
    result["recommendations"] = ["Install and enable a host firewall, or document an alternative firewall strategy"]
    return result


def _check_ufw() -> FirewallCheck | None:
    if not command_available("ufw"):
        return None

    command_result = run_command(["ufw", "status"])
    if not command_result.succeeded:
        return FirewallCheck(
            name="ufw",
            active=False,
            finding="Unable to determine UFW status",
            recommendation="Run `ufw status` with sufficient privileges and verify the firewall state",
        )
    if "Status: active" in command_result.stdout:
        return FirewallCheck("ufw", True, "", "")
    return FirewallCheck(
        name="ufw",
        active=False,
        finding="UFW is installed but inactive",
        recommendation="Enable UFW and define explicit inbound rules",
    )


def _check_firewalld() -> FirewallCheck | None:
    if not command_available("firewall-cmd"):
        return None

    command_result = run_command(["firewall-cmd", "--state"])
    if command_result.stdout.strip() == "running":
        return FirewallCheck("firewalld", True, "", "")

    if command_result.stdout.strip() == "not running":
        return FirewallCheck(
            name="firewalld",
            active=False,
            finding="firewalld is installed but inactive",
            recommendation="Start firewalld or document an alternative active host firewall",
        )

    return FirewallCheck(
        name="firewalld",
        active=False,
        finding="Unable to determine firewalld status",
        recommendation="Run `firewall-cmd --state` and verify the host firewall configuration",
    )


def _check_nftables() -> FirewallCheck | None:
    if not command_available("nft"):
        return None

    if command_available("systemctl"):
        service_result = run_command(["systemctl", "is-active", "nftables"])
        service_state = service_result.stdout.strip()
        if service_state == "active":
            return FirewallCheck("nftables", True, "", "")
        if service_state in {"inactive", "failed"}:
            return FirewallCheck(
                name="nftables",
                active=False,
                finding="nftables is installed but inactive",
                recommendation="Start nftables or document an alternative active host firewall",
            )

    command_result = run_command(["nft", "list", "ruleset"])
    if command_result.succeeded and command_result.stdout.strip():
        return FirewallCheck("nftables", True, "", "")

    return FirewallCheck(
        name="nftables",
        active=False,
        finding="Unable to determine nftables status",
        recommendation="Run `nft list ruleset` with sufficient privileges and verify the firewall state",
    )
