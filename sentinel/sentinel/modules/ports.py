"""Open port and binding checks."""

from __future__ import annotations

from collections import defaultdict
import ipaddress

from sentinel.utils import run_command, split_host_port, unique

SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    111: "rpcbind",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    2049: "NFS",
    2375: "Docker API",
    2376: "Docker API (TLS)",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6443: "Kubernetes API",
    6379: "Redis",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}
PRIVILEGED_PORT_LIMIT = 1024
WILDCARD_HOSTS = {"0.0.0.0", "::", "*", "[::]"}
PRIVATE_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def run() -> dict[str, object]:
    """Inspect listening sockets and flag risky exposure patterns."""

    result: dict[str, object] = {
        "module": "ports",
        "status": "ok",
        "score_impact": 0,
        "findings": [],
        "recommendations": [],
    }

    command_result = run_command(["ss", "-tulpnH"])
    if not command_result.succeeded:
        result["status"] = "warning"
        result["score_impact"] = -5
        result["findings"] = ["Unable to inspect listening ports"]
        result["recommendations"] = ["Install the `ss` utility and review exposed services manually"]
        return result

    findings: list[str] = []
    recommendations: list[str] = []
    score_impact = 0

    bindings_by_port = _collect_bindings_by_port(command_result.stdout)
    for port, hosts in bindings_by_port.items():
        port_findings, port_recommendations, port_impact = _assess_port_bindings(port, hosts)
        findings.extend(port_findings)
        recommendations.extend(port_recommendations)
        score_impact += port_impact

    findings = unique(findings)
    recommendations = unique(recommendations)

    if findings:
        result["status"] = "warning"
        result["score_impact"] = max(score_impact, -20)
        result["findings"] = findings
        result["recommendations"] = recommendations

    return result


def _collect_bindings_by_port(ss_output: str) -> dict[int, set[str]]:
    """Group listening hosts by port from raw ``ss`` output."""

    bindings_by_port: dict[int, set[str]] = defaultdict(set)

    for line in ss_output.splitlines():
        parts = line.split(maxsplit=6)
        if len(parts) < 5:
            continue

        local_endpoint = parts[4]
        host, port = split_host_port(local_endpoint)
        if port is None:
            continue

        bindings_by_port[port].add(_normalize_host(host))

    return dict(bindings_by_port)


def _assess_port_bindings(port: int, hosts: set[str]) -> tuple[list[str], list[str], int]:
    """Assess exposure for a port based on all of its listening hosts."""

    findings: list[str] = []
    recommendations: list[str] = []
    score_impact = 0
    sensitive_service = SENSITIVE_PORTS.get(port)

    categorized_hosts = _categorize_hosts(hosts)

    if categorized_hosts["wildcard"]:
        wildcard_host = categorized_hosts["wildcard"][0]
        if sensitive_service is not None:
            findings.append(
                f"Sensitive service exposed on port {port} ({sensitive_service}) via all interfaces "
                f"({wildcard_host})"
            )
            recommendations.append(f"Review whether port {port} must be reachable from untrusted networks")
            score_impact -= 6
            return findings, recommendations, score_impact

        if port <= PRIVILEGED_PORT_LIMIT:
            findings.append(f"Privileged service on port {port} is listening on all interfaces ({wildcard_host})")
            recommendations.append(f"Restrict port {port} to required interfaces only")
            score_impact -= 3

        return findings, recommendations, score_impact

    if sensitive_service is None:
        return findings, recommendations, score_impact

    if categorized_hosts["public"] or categorized_hosts["unknown"]:
        exposed_hosts = categorized_hosts["public"] + categorized_hosts["unknown"]
        findings.append(
            f"Sensitive service exposed on port {port} ({sensitive_service}) via "
            f"{_format_host_list(exposed_hosts)}"
        )
        recommendations.append(f"Review whether port {port} must be reachable from untrusted networks")
        score_impact -= 4
        return findings, recommendations, score_impact

    if categorized_hosts["private"]:
        private_hosts = categorized_hosts["private"]
        if port != 53:
            findings.append(
                f"Sensitive service on port {port} ({sensitive_service}) is bound to private "
                f"interface {_format_host_list(private_hosts)}"
            )
            recommendations.append(f"Confirm that port {port} is only reachable from trusted internal networks")
            score_impact -= 2
        return findings, recommendations, score_impact

    return findings, recommendations, score_impact


def _categorize_hosts(hosts: set[str]) -> dict[str, list[str]]:
    """Bucket hosts by exposure context."""

    categories = {
        "wildcard": [],
        "loopback": [],
        "private": [],
        "public": [],
        "unknown": [],
    }

    for host in sorted(hosts):
        categories[_classify_bind_address(host)].append(host)

    return categories


def _classify_bind_address(host: str) -> str:
    """Classify a bind address by exposure context."""

    normalized_host = _normalize_host(host)
    if _is_wildcard_host(normalized_host):
        return "wildcard"
    if _is_loopback_host(normalized_host):
        return "loopback"
    if _is_private_host(normalized_host):
        return "private"

    try:
        address = _parse_ip_address(normalized_host)
    except ValueError:
        return "unknown"

    if address.is_unspecified:
        return "wildcard"
    return "public"


def _normalize_host(host: str) -> str:
    """Normalize a host string extracted from ``ss`` output."""

    cleaned = host.strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", maxsplit=1)[0]
    return cleaned or "*"


def _is_wildcard_host(host: str) -> bool:
    """Return True when the host indicates all-interface binding."""

    if host in WILDCARD_HOSTS:
        return True

    try:
        return _parse_ip_address(host).is_unspecified
    except ValueError:
        return False


def _is_loopback_host(host: str) -> bool:
    """Return True when the host is loopback-only."""

    if host == "localhost":
        return True

    try:
        return _parse_ip_address(host).is_loopback
    except ValueError:
        return False


def _is_private_host(host: str) -> bool:
    """Return True when the host is bound to an internal/private interface."""

    try:
        address = _parse_ip_address(host)
    except ValueError:
        return False

    if isinstance(address, ipaddress.IPv4Address):
        return any(address in network for network in PRIVATE_IPV4_NETWORKS)
    return address.is_private


def _parse_ip_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse IPv4, IPv6, and IPv4-mapped IPv6 bind addresses."""

    address = ipaddress.ip_address(host)
    ipv4_mapped = getattr(address, "ipv4_mapped", None)
    if ipv4_mapped is not None:
        return ipv4_mapped
    return address


def _format_host_list(hosts: list[str]) -> str:
    """Render host lists in a stable, readable format."""

    if len(hosts) == 1:
        return hosts[0]
    return ", ".join(hosts)
