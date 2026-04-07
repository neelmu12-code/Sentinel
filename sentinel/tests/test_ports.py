from sentinel.modules import ports


def test_classify_bind_address_handles_loopback_private_and_wildcard():
    assert ports._classify_bind_address("127.0.0.1") == "loopback"
    assert ports._classify_bind_address("10.0.0.5") == "private"
    assert ports._classify_bind_address("0.0.0.0") == "wildcard"


def test_high_unprivileged_wildcard_port_does_not_generate_noise():
    findings, recommendations, impact = ports._assess_port_bindings(52012, {"0.0.0.0"})

    assert findings == []
    assert recommendations == []
    assert impact == 0


def test_private_dns_binding_is_not_flagged():
    findings, recommendations, impact = ports._assess_port_bindings(53, {"10.0.0.2"})

    assert findings == []
    assert recommendations == []
    assert impact == 0


def test_public_sensitive_service_is_flagged():
    findings, recommendations, impact = ports._assess_port_bindings(8080, {"203.0.113.10"})

    assert "Sensitive service exposed on port 8080 (HTTP-alt)" in findings[0]
    assert recommendations == ["Review whether port 8080 must be reachable from untrusted networks"]
    assert impact == -4
