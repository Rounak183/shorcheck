from datetime import datetime, timezone

import pytest

from shor_portero.inventory import default_owner, dns_asset, ssh_asset, tls_assets
from shor_portero.model import Finding, OwnerKind, QuantumRisk, Severity
from shor_portero.rules import cert_expiry, evaluate


def ids(findings):
    return sorted(f.rule_id for f in findings)


def test_good_endpoint_has_only_certificate_note(make_tls_probe):
    assets = tls_assets(make_tls_probe(), default_owner("example.test", "web-team"))
    findings = evaluate(assets)
    assert ids(findings) == ["PQC-CERT-001"]
    f = findings[0]
    assert f.quantum_risk == QuantumRisk.MEDIUM
    assert f.owner.kind == OwnerKind.TEAM and f.owner.name == "web-team"
    kex = [u for u in assets[0].crypto_uses if u.purpose.value == "key-exchange"]
    assert kex[0].algorithm == "X25519MLKEM768" and kex[0].quantum_risk == QuantumRisk.NONE


def test_bad_endpoint(make_tls_probe):
    probe = make_tls_probe(
        pq="not_supported",
        tls10="accepted",
        tls11="accepted",
        rsa="accepted",
        version="TLSv1.2",
        cipher="ECDHE-RSA-AES128-GCM-SHA256",
        key=("RSA", 1024, {}),
        verified=False,
    )
    findings = evaluate(tls_assets(probe, default_owner("example.test", None)))
    assert ids(findings) == [
        "HYG-CERT-002",
        "HYG-CERT-003",
        "HYG-TLS-001",
        "HYG-TLS-002",
        "HYG-TLS-003",
        "HYG-TLS-004",
        "PQC-CERT-001",
        "PQC-SYM-001",
        "PQC-TLS-KEX-001",
    ]
    by_id = {f.rule_id: f for f in findings}
    assert by_id["PQC-TLS-KEX-001"].quantum_risk == QuantumRisk.HIGH
    assert by_id["PQC-TLS-KEX-001"].severity == Severity.HIGH
    assert "handshake_failure" in by_id["PQC-TLS-KEX-001"].description
    assert by_id["PQC-SYM-001"].quantum_risk == QuantumRisk.LOW
    # sorted most severe first, and every finding has evidence and an owner
    assert [f.severity.rank for f in findings] == sorted(f.severity.rank for f in findings)
    assert all(f.evidence and f.owner.name for f in findings)
    assert findings[0].owner.kind == OwnerKind.UNKNOWN


def test_untestable_pq_check_gives_no_finding(make_tls_probe):
    probe = make_tls_probe(pq="error")
    assert "PQC-TLS-KEX-001" not in ids(evaluate(tls_assets(probe, default_owner("x", None))))


def test_cert_expiry(make_tls_probe):
    probe = make_tls_probe(not_after="2026-01-10T00:00:00+00:00")
    cert = tls_assets(probe, default_owner("x", None))[1]
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    (f,) = cert_expiry(cert, now=now)
    assert f.severity == Severity.MEDIUM and "9 days" in f.title
    (f,) = cert_expiry(cert, now=datetime(2026, 2, 1, tzinfo=timezone.utc))
    assert f.severity == Severity.HIGH
    assert cert_expiry(cert, now=datetime(2025, 1, 1, tzinfo=timezone.utc)) == []


def test_ssh_rules(make_evidence):
    classical = make_evidence(
        "ssh-kexinit",
        "old.test:22",
        "ok",
        kex_algorithms=["curve25519-sha256", "diffie-hellman-group14-sha1", "ext-info-s"],
        server_host_key_algorithms=["ssh-rsa", "ssh-ed25519"],
        pq_kex_offered=[],
        weak_kex_offered=["diffie-hellman-group14-sha1"],
    )
    asset = ssh_asset("old.test", 22, classical, default_owner("old.test", None))
    assert ids(evaluate([asset])) == [
        "HYG-SSH-001",
        "HYG-SSH-002",
        "PQC-SSH-HOSTKEY-001",
        "PQC-SSH-KEX-001",
    ]
    kex_risks = {
        u.algorithm: u.quantum_risk for u in asset.crypto_uses if u.purpose.value == "key-exchange"
    }
    assert "ext-info-s" not in kex_risks

    modern = make_evidence(
        "ssh-kexinit",
        "new.test:22",
        "ok",
        kex_algorithms=["mlkem768x25519-sha256", "curve25519-sha256"],
        server_host_key_algorithms=["ssh-ed25519"],
        pq_kex_offered=["mlkem768x25519-sha256"],
        weak_kex_offered=[],
    )
    asset = ssh_asset("new.test", 22, modern, default_owner("new.test", None))
    assert ids(evaluate([asset])) == ["PQC-SSH-HOSTKEY-001"]
    risks = {u.algorithm: u.quantum_risk for u in asset.crypto_uses}
    assert risks["mlkem768x25519-sha256"] == QuantumRisk.NONE
    assert risks["curve25519-sha256"] == QuantumRisk.HIGH

    failed = make_evidence("ssh-kexinit", "down.test:22", "error", ok=False)
    assert evaluate([ssh_asset("down.test", 22, failed, default_owner("d", None))]) == []


def test_dns_rules(make_evidence):
    unsigned = make_evidence(
        "dnssec",
        "a.test",
        "unsigned",
        zone="a.test.",
        parent_zone="test.",
        zone_dnskey_count=0,
        zone_ds_count=0,
        dnskey_algorithms=[],
    )
    assert ids(evaluate([dns_asset(unsigned, default_owner("a.test", None))])) == ["HYG-DNS-001"]
    signed = make_evidence(
        "dnssec",
        "b.test",
        "signed",
        zone="b.test.",
        parent_zone="test.",
        zone_dnskey_count=2,
        zone_ds_count=1,
        dnskey_algorithms=["ECDSAP256SHA256"],
    )
    assert ids(evaluate([dns_asset(signed, default_owner("b.test", None))])) == ["PQC-DNS-001"]


def test_finding_requires_evidence():
    with pytest.raises(ValueError):
        Finding(
            rule_id="X",
            title="t",
            severity=Severity.LOW,
            quantum_risk=QuantumRisk.LOW,
            asset_id="a",
            owner=default_owner("a", None),
            description="d",
            recommendation="r",
            evidence=[],
        )
