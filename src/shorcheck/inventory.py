"""Turn raw probe evidence into inventory assets and crypto uses."""

from __future__ import annotations

from .model import Asset, AssetType, CryptoUse, Evidence, Owner, OwnerKind, Purpose, QuantumRisk
from .probes.ssh import PQ_KEX
from .probes.tls import TLSProbeResult


def default_owner(host: str, team: str | None) -> Owner:
    if team:
        return Owner(OwnerKind.TEAM, team)
    return Owner(
        OwnerKind.UNKNOWN,
        f"operator of {host}",
        "not attributed yet: pass --owner, or use the cloud collectors (M2) to tell "
        "provider-managed settings from your team's",
    )


def classify_symmetric(cipher: str) -> tuple[str, int | None]:
    """Pull the bulk cipher out of a suite name, e.g. TLS_AES_256_GCM_SHA384 -> AES-256-GCM."""
    c = cipher.upper()
    if "CHACHA20" in c:
        return "ChaCha20-Poly1305", 256
    for bits in (256, 128):
        if f"AES_{bits}" in c or f"AES{bits}" in c:
            mode = "GCM" if "GCM" in c else ("CBC" if "CBC" in c or "SHA" in c else "")
            return f"AES-{bits}" + (f"-{mode}" if mode else ""), bits
    if "3DES" in c or "DES-CBC3" in c:
        return "3DES", 112
    return cipher, None


def tls_assets(probe: TLSProbeResult, owner: Owner) -> list[Asset]:
    host, port = probe.host, probe.port
    checks = probe.checks
    default = checks["tls-default"]
    pq = checks["tls-pq-hybrid"]
    endpoint = Asset(
        id=f"tls:{host}:{port}",
        type=AssetType.ENDPOINT,
        name=f"{host}:{port}",
        owner=owner,
        evidence=list(checks.values()),
        properties={
            "protocol": "TLS",
            "checks": {name: ev.result.get("status") for name, ev in checks.items()},
        },
    )
    assets = [endpoint]

    # Key exchange as negotiated by an ordinary client, and the PQ capability.
    if pq.result.get("status") == "supported":
        endpoint.crypto_uses.append(
            CryptoUse(
                algorithm="X25519MLKEM768",
                purpose=Purpose.KEY_EXCHANGE,
                protocol="TLSv1.3",
                parameters={"hybrid": True, "components": ["ML-KEM-768", "X25519"]},
                quantum_risk=QuantumRisk.NONE,
                evidence=[pq],
            )
        )
    elif pq.result.get("status") == "not_supported":
        group = default.result.get("group") or "ECDHE (classical group; exact curve not reported)"
        endpoint.crypto_uses.append(
            CryptoUse(
                algorithm=group,
                purpose=Purpose.KEY_EXCHANGE,
                protocol=default.result.get("version") or "TLS",
                quantum_risk=QuantumRisk.HIGH,
                evidence=[pq, default],
            )
        )
    if checks["tls-rsa-kex"].result.get("status") == "accepted":
        endpoint.crypto_uses.append(
            CryptoUse(
                algorithm="RSA key transport",
                purpose=Purpose.KEY_EXCHANGE,
                protocol="TLSv1.2",
                parameters={"cipher_suite": checks["tls-rsa-kex"].result.get("cipher_suite")},
                quantum_risk=QuantumRisk.HIGH,
                evidence=[checks["tls-rsa-kex"]],
            )
        )
    if default.ok:
        endpoint.crypto_uses.append(
            CryptoUse(
                algorithm=default.result.get("version", "TLS"),
                purpose=Purpose.PROTOCOL,
                protocol="TLS",
                quantum_risk=QuantumRisk.LOW,
                evidence=[default],
            )
        )
        algo, bits = classify_symmetric(default.result.get("cipher", ""))
        endpoint.crypto_uses.append(
            CryptoUse(
                algorithm=algo,
                purpose=Purpose.SYMMETRIC,
                protocol=default.result.get("version", "TLS"),
                key_size=bits,
                parameters={"cipher_suite": default.result.get("cipher")},
                quantum_risk=QuantumRisk.LOW,
                evidence=[default],
            )
        )

    cert = default.result.get("certificate")
    if cert:
        cert_asset = Asset(
            id=f"cert:{cert['sha256_fingerprint'][:16]}",
            type=AssetType.CERTIFICATE,
            name=cert["subject"],
            owner=owner,
            evidence=[default],
            properties={
                "endpoint": endpoint.id,
                "issuer": cert["issuer"],
                "not_after": cert["not_after"],
                "verified": default.result.get("verified"),
                "verify_error": default.result.get("verify_error"),
            },
        )
        cert_asset.crypto_uses = [
            CryptoUse(
                algorithm=cert["public_key_type"],
                purpose=Purpose.CERTIFICATE,
                protocol="X.509",
                key_size=cert["public_key_size"],
                parameters=cert["public_key_params"],
                quantum_risk=QuantumRisk.MEDIUM,
                evidence=[default],
            ),
            CryptoUse(
                algorithm=cert["signature_algorithm"],
                purpose=Purpose.SIGNATURE,
                protocol="X.509",
                quantum_risk=QuantumRisk.MEDIUM,
                evidence=[default],
            ),
        ]
        endpoint.properties["certificate"] = cert_asset.id
        assets.append(cert_asset)
    return assets


def ssh_asset(host: str, port: int, evidence: Evidence, owner: Owner) -> Asset:
    asset = Asset(
        id=f"ssh:{host}:{port}",
        type=AssetType.ENDPOINT,
        name=f"{host}:{port}",
        owner=owner,
        evidence=[evidence],
        properties={"protocol": "SSH", "status": evidence.result.get("status")},
    )
    if not evidence.ok:
        return asset
    asset.properties["server_ident"] = evidence.result.get("server_ident")
    for algo in evidence.result.get("kex_algorithms", []):
        if algo.startswith(("ext-info-", "kex-strict-")):
            continue
        asset.crypto_uses.append(
            CryptoUse(
                algorithm=algo,
                purpose=Purpose.KEY_EXCHANGE,
                protocol="SSH-2",
                quantum_risk=QuantumRisk.NONE if algo in PQ_KEX else QuantumRisk.HIGH,
                evidence=[evidence],
            )
        )
    for algo in evidence.result.get("server_host_key_algorithms", []):
        asset.crypto_uses.append(
            CryptoUse(
                algorithm=algo,
                purpose=Purpose.SIGNATURE,
                protocol="SSH-2",
                parameters={"role": "host key"},
                quantum_risk=QuantumRisk.MEDIUM,
                evidence=[evidence],
            )
        )
    return asset


def dns_asset(evidence: Evidence, owner: Owner) -> Asset:
    zone = evidence.result.get("zone") or evidence.target
    asset = Asset(
        id=f"dns:{zone}",
        type=AssetType.DNS_ZONE,
        name=zone,
        owner=owner,
        evidence=[evidence],
        properties={k: v for k, v in evidence.result.items() if k != "resolvers"},
    )
    for algo in evidence.result.get("dnskey_algorithms", []):
        asset.crypto_uses.append(
            CryptoUse(
                algorithm=algo,
                purpose=Purpose.SIGNATURE,
                protocol="DNSSEC",
                quantum_risk=QuantumRisk.MEDIUM,
                evidence=[evidence],
            )
        )
    return asset
