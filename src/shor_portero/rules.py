"""Rules: turn inventory assets into findings.

Two families:

* ``PQC-*``  quantum exposure. The quantum risk class follows
  :class:`~shor_portero.model.QuantumRisk`: classical key exchange = high
  (harvest now, decrypt later), classical signatures/certificates = medium,
  symmetric crypto = low.
* ``HYG-*``  classical hygiene that a regulator will ask about anyway (old TLS
  versions, no forward secrecy, no DNSSEC, certificate problems). Where a hygiene
  issue also blocks post-quantum migration (e.g. no TLS 1.3, hence no hybrid
  groups) its quantum risk is set accordingly; otherwise it is ``none``.

Each rule is a small function ``(asset) -> list[Finding]``. Rules only read
evidence already collected; they never touch the network.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timezone

from .model import Asset, AssetType, Evidence, Finding, QuantumRisk, Severity

Rule = Callable[[Asset], list[Finding]]
RULES: list[Rule] = []


def rule(fn: Rule) -> Rule:
    RULES.append(fn)
    return fn


def _ev(asset: Asset, method: str) -> Evidence | None:
    for ev in asset.evidence:
        if ev.method == method:
            return ev
    return None


def _status(asset: Asset, method: str) -> str | None:
    ev = _ev(asset, method)
    return ev.result.get("status") if ev else None


def _finding(asset: Asset, evidence: Iterable[Evidence | None], **kw) -> Finding:
    return Finding(asset_id=asset.id, owner=asset.owner, evidence=[e for e in evidence if e], **kw)


def _is_tls(asset: Asset) -> bool:
    return asset.type == AssetType.ENDPOINT and asset.properties.get("protocol") == "TLS"


def _is_ssh(asset: Asset) -> bool:
    return asset.type == AssetType.ENDPOINT and asset.properties.get("protocol") == "SSH"


# --- TLS ------------------------------------------------------------------------


@rule
def tls_no_pq_kex(asset: Asset) -> list[Finding]:
    if not _is_tls(asset) or _status(asset, "tls-pq-hybrid") != "not_supported":
        return []
    pq = _ev(asset, "tls-pq-hybrid")
    return [
        _finding(
            asset,
            [pq, _ev(asset, "tls-default")],
            rule_id="PQC-TLS-KEX-001",
            title="TLS key exchange is classical only (no X25519MLKEM768)",
            severity=Severity.HIGH,
            quantum_risk=QuantumRisk.HIGH,
            description=(
                "The server refused a TLS 1.3 ClientHello that offered only the hybrid "
                f"post-quantum group X25519MLKEM768 (server answered: {pq.result.get('kind')}"
                + (f", alert {pq.result['alert']}" if pq.result.get("alert") else "")
                + "). Session keys are agreed with classical ECDH only, so traffic recorded "
                "today can be decrypted once a quantum computer can run Shor's algorithm "
                "(harvest now, decrypt later)."
            ),
            recommendation=(
                "Enable the hybrid group X25519MLKEM768 on whatever terminates TLS for this "
                "endpoint (OpenSSL >= 3.5, BoringSSL/AWS-LC, Go >= 1.24, or the load balancer / "
                "CDN setting) and keep X25519 as fallback for older clients."
            ),
        )
    ]


@rule
def tls_legacy_versions(asset: Asset) -> list[Finding]:
    if not _is_tls(asset):
        return []
    out = []
    for method, label, sev in (
        ("tls-legacy-1.0", "TLS 1.0", Severity.HIGH),
        ("tls-legacy-1.1", "TLS 1.1", Severity.MEDIUM),
    ):
        if _status(asset, method) != "accepted":
            continue
        ev = _ev(asset, method)
        out.append(
            _finding(
                asset,
                [ev],
                rule_id="HYG-TLS-001" if label == "TLS 1.0" else "HYG-TLS-002",
                title=f"{label} is still accepted",
                severity=sev,
                quantum_risk=QuantumRisk.HIGH,
                description=(
                    f"The server completed a {label} ServerHello with "
                    f"{ev.result.get('cipher_suite')}. {label} is deprecated (RFC 8996) and "
                    "cannot carry post-quantum key exchange, which exists only in TLS 1.3."
                ),
                recommendation=(
                    "Set the minimum TLS version to 1.2 (better: 1.3 where clients allow) in the "
                    "TLS policy of this endpoint."
                ),
            )
        )
    return out


@rule
def tls_rsa_key_exchange(asset: Asset) -> list[Finding]:
    if not _is_tls(asset) or _status(asset, "tls-rsa-kex") != "accepted":
        return []
    ev = _ev(asset, "tls-rsa-kex")
    return [
        _finding(
            asset,
            [ev],
            rule_id="HYG-TLS-003",
            title="TLS 1.2 static RSA key exchange accepted (no forward secrecy)",
            severity=Severity.HIGH,
            quantum_risk=QuantumRisk.HIGH,
            description=(
                f"The server accepted {ev.result.get('cipher_suite')}. With RSA key transport "
                "the session secret is encrypted to the certificate key, so anyone who later "
                "obtains or breaks that one key decrypts every recorded session."
            ),
            recommendation=(
                "Remove TLS_RSA_* cipher suites from the TLS policy; allow only ECDHE suites in "
                "TLS 1.2 and prefer TLS 1.3."
            ),
        )
    ]


@rule
def tls_no_tls13(asset: Asset) -> list[Finding]:
    ev = _ev(asset, "tls-default") if _is_tls(asset) else None
    if not ev or not ev.ok or ev.result.get("version") == "TLSv1.3":
        return []
    return [
        _finding(
            asset,
            [ev],
            rule_id="HYG-TLS-004",
            title="TLS 1.3 not negotiated",
            severity=Severity.MEDIUM,
            quantum_risk=QuantumRisk.HIGH,
            description=(
                f"A default client negotiated {ev.result.get('version')}. Post-quantum hybrid "
                "key exchange requires TLS 1.3."
            ),
            recommendation="Enable TLS 1.3 on this endpoint.",
        )
    ]


@rule
def tls_symmetric_128(asset: Asset) -> list[Finding]:
    if not _is_tls(asset):
        return []
    for use in asset.crypto_uses:
        if use.purpose.value == "symmetric" and use.key_size == 128:
            return [
                _finding(
                    asset,
                    use.evidence,
                    rule_id="PQC-SYM-001",
                    title=f"Default cipher uses a 128-bit key ({use.algorithm})",
                    severity=Severity.INFO,
                    quantum_risk=QuantumRisk.LOW,
                    description=(
                        "Grover's algorithm roughly halves the effective strength of symmetric "
                        "keys. AES-128 remains acceptable under current NIST guidance; CNSA 2.0 "
                        "requires AES-256."
                    ),
                    recommendation=(
                        "No urgent action. If CNSA 2.0 applies, prefer TLS_AES_256_GCM_SHA384."
                    ),
                )
            ]
    return []


# --- certificates -----------------------------------------------------------------


@rule
def cert_classical(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.CERTIFICATE:
        return []
    key = next(u for u in asset.crypto_uses if u.purpose.value == "certificate")
    sig = next(u for u in asset.crypto_uses if u.purpose.value == "signature")
    size = f"-{key.key_size}" if key.key_size and key.algorithm in ("RSA", "DSA") else ""
    curve = f" ({key.parameters['curve']})" if key.parameters.get("curve") else ""
    return [
        _finding(
            asset,
            key.evidence,
            rule_id="PQC-CERT-001",
            title=f"Certificate uses classical {key.algorithm}{size}{curve} with {sig.algorithm}",
            severity=Severity.LOW,
            quantum_risk=QuantumRisk.MEDIUM,
            description=(
                "The certificate key and signature are quantum-vulnerable. Forging them needs "
                "a quantum computer at attack time, so this is less urgent than key exchange, "
                "and public CAs do not yet issue ML-DSA certificates."
            ),
            recommendation=(
                "Track for migration to ML-DSA (FIPS 204) certificates once your CA supports "
                "them; keep issuance automated (ACME) and lifetimes short so the switch is a "
                "configuration change."
            ),
        )
    ]


@rule
def cert_rsa_small(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.CERTIFICATE:
        return []
    out = []
    for use in asset.crypto_uses:
        if (
            use.purpose.value == "certificate"
            and use.algorithm == "RSA"
            and (use.key_size or 0) < 2048
        ):
            out.append(
                _finding(
                    asset,
                    use.evidence,
                    rule_id="HYG-CERT-003",
                    title=f"RSA certificate key is only {use.key_size} bits",
                    severity=Severity.HIGH,
                    quantum_risk=QuantumRisk.MEDIUM,
                    description="RSA keys below 2048 bits are below every current baseline.",
                    recommendation="Reissue the certificate with RSA-3072 or ECDSA P-256.",
                )
            )
    return out


@rule
def cert_verification(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.CERTIFICATE or asset.properties.get("verified") is not False:
        return []
    return [
        _finding(
            asset,
            asset.evidence,
            rule_id="HYG-CERT-002",
            title="Certificate does not verify against the system trust store",
            severity=Severity.HIGH,
            quantum_risk=QuantumRisk.NONE,
            description=f"Verification error: {asset.properties.get('verify_error')}.",
            recommendation="Serve a complete chain from a trusted CA that matches the host name.",
        )
    ]


@rule
def cert_expiry(asset: Asset, now: datetime | None = None) -> list[Finding]:
    if asset.type != AssetType.CERTIFICATE:
        return []
    not_after = datetime.fromisoformat(asset.properties["not_after"])
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    days = (not_after - (now or datetime.now(timezone.utc))).days
    if days >= 14:
        return []
    expired = days < 0
    return [
        _finding(
            asset,
            asset.evidence,
            rule_id="HYG-CERT-001",
            title="Certificate has expired" if expired else f"Certificate expires in {days} days",
            severity=Severity.HIGH if expired else Severity.MEDIUM,
            quantum_risk=QuantumRisk.NONE,
            description=f"notAfter = {asset.properties['not_after']}.",
            recommendation="Renew the certificate; automate renewal (ACME or managed certificates).",
        )
    ]


# --- SSH ------------------------------------------------------------------------


@rule
def ssh_no_pq_kex(asset: Asset) -> list[Finding]:
    if not _is_ssh(asset) or asset.properties.get("status") != "ok":
        return []
    ev = asset.evidence[0]
    if ev.result.get("pq_kex_offered"):
        return []
    return [
        _finding(
            asset,
            [ev],
            rule_id="PQC-SSH-KEX-001",
            title="SSH server offers no post-quantum hybrid key exchange",
            severity=Severity.HIGH,
            quantum_risk=QuantumRisk.HIGH,
            description=(
                "KEXINIT lists only classical key exchanges: "
                + ", ".join(
                    a
                    for a in ev.result.get("kex_algorithms", [])
                    if not a.startswith(("ext-info-", "kex-strict-"))
                )
                + ". Recorded SSH sessions are exposed to harvest-now-decrypt-later."
            ),
            recommendation=(
                "Upgrade to OpenSSH >= 9.9 (mlkem768x25519-sha256, default from 10.0) or at "
                "least 9.0 (sntrup761x25519-sha512) and put the hybrid first in KexAlgorithms."
            ),
        )
    ]


@rule
def ssh_classical_host_keys(asset: Asset) -> list[Finding]:
    if not _is_ssh(asset) or asset.properties.get("status") != "ok":
        return []
    ev = asset.evidence[0]
    keys = ev.result.get("server_host_key_algorithms", [])
    return [
        _finding(
            asset,
            [ev],
            rule_id="PQC-SSH-HOSTKEY-001",
            title="SSH host keys are classical",
            severity=Severity.LOW,
            quantum_risk=QuantumRisk.MEDIUM,
            description=f"Host key algorithms offered: {', '.join(keys)}.",
            recommendation=(
                "Nothing to switch to yet in mainstream OpenSSH; keep an inventory of host keys "
                "and plan rotation to post-quantum signatures when they are standardised for SSH."
            ),
        )
    ]


@rule
def ssh_weak(asset: Asset) -> list[Finding]:
    if not _is_ssh(asset) or asset.properties.get("status") != "ok":
        return []
    ev = asset.evidence[0]
    out = []
    weak = ev.result.get("weak_kex_offered", [])
    if weak:
        out.append(
            _finding(
                asset,
                [ev],
                rule_id="HYG-SSH-001",
                title="SSH server offers SHA-1 / 1024-bit Diffie-Hellman key exchange",
                severity=Severity.MEDIUM,
                quantum_risk=QuantumRisk.HIGH,
                description=f"Weak key exchanges offered: {', '.join(weak)}.",
                recommendation="Remove them from KexAlgorithms.",
            )
        )
    if "ssh-rsa" in ev.result.get("server_host_key_algorithms", []):
        out.append(
            _finding(
                asset,
                [ev],
                rule_id="HYG-SSH-002",
                title="SSH server still offers ssh-rsa (RSA with SHA-1) host key signatures",
                severity=Severity.LOW,
                quantum_risk=QuantumRisk.MEDIUM,
                description="ssh-rsa signatures use SHA-1, disabled by default since OpenSSH 8.8.",
                recommendation="Offer rsa-sha2-256/512 or ssh-ed25519 only.",
            )
        )
    return out


# --- DNS ------------------------------------------------------------------------


@rule
def dns_unsigned(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.DNS_ZONE:
        return []
    status = asset.properties.get("status")
    if status not in ("unsigned", "partial"):
        return []
    ev = asset.evidence[0]
    return [
        _finding(
            asset,
            [ev],
            rule_id="HYG-DNS-001",
            title="DNSSEC not enabled" if status == "unsigned" else "DNSSEC chain incomplete",
            severity=Severity.MEDIUM,
            quantum_risk=QuantumRisk.NONE,
            description=(
                f"Zone {asset.name}: {ev.result.get('zone_dnskey_count')} DNSKEY records, "
                f"{ev.result.get('zone_ds_count')} DS records in parent "
                f"{ev.result.get('parent_zone')}. Without a signed chain, DNS answers for this "
                "zone can be spoofed."
            ),
            recommendation=(
                "Enable DNSSEC signing at the DNS provider and publish the DS record at the "
                "registrar / parent zone."
            ),
        )
    ]


@rule
def dns_classical(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.DNS_ZONE or not asset.crypto_uses:
        return []
    algos = ", ".join(u.algorithm for u in asset.crypto_uses)
    return [
        _finding(
            asset,
            asset.evidence,
            rule_id="PQC-DNS-001",
            title=f"DNSSEC signs with classical algorithms ({algos})",
            severity=Severity.INFO,
            quantum_risk=QuantumRisk.MEDIUM,
            description="DNSSEC signatures are quantum-vulnerable; no post-quantum DNSSEC "
            "algorithm is standardised yet.",
            recommendation="Track; keep key rollover automated so an algorithm change is routine.",
        )
    ]


def evaluate(assets: list[Asset]) -> list[Finding]:
    findings = [f for asset in assets for r in RULES for f in r(asset)]
    findings.sort(key=lambda f: (f.severity.rank, f.asset_id, f.rule_id))
    return findings
