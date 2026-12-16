"""Rules for Google Cloud configuration.

Same families and risk classes as the endpoint and code rules. Certificates found
in Google Cloud are ordinary CERTIFICATE assets, so the shared certificate rules
(``PQC-CERT-001``, ``HYG-CERT-001``, ``HYG-CERT-003``) apply to them as well.

A finding about a setting names who can change it: the project's owner for
policies, keys and databases (Google applies a default only when nothing is set).
"""

from __future__ import annotations

from collections.abc import Callable

from ..model import Asset, AssetType, Finding, QuantumRisk, Severity

GcpRule = Callable[[Asset], list[Finding]]
GCP_RULES: list[GcpRule] = []


def gcp_rule(fn: GcpRule) -> GcpRule:
    GCP_RULES.append(fn)
    return fn


def _f(asset: Asset, **kw) -> Finding:
    return Finding(asset_id=asset.id, owner=asset.owner, evidence=list(asset.evidence), **kw)


def _used_by(asset: Asset) -> str:
    used = asset.properties.get("used_by") or []
    if not used:
        return " It is not attached to any load balancer frontend right now."
    more = f" and {len(used) - 5} more" if len(used) > 5 else ""
    return f" Used by: {', '.join(used[:5])}{more}."


def _default_note(asset: Asset) -> str:
    if asset.properties.get("implicit_default"):
        return (
            " These frontends have no SSL policy attached, so Google Cloud's default "
            "applies (COMPATIBLE profile, minimum TLS 1.0)."
        )
    return ""


# --------------------------------------------------------------------------- SSL policies


@gcp_rule
def policy_min_tls(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.TLS_POLICY:
        return []
    min_tls = asset.properties.get("min_tls_version", "TLS_1_0")
    if min_tls not in ("TLS_1_0", "TLS_1_1"):
        return []
    in_use = bool(asset.properties.get("used_by"))
    return [
        _f(
            asset,
            rule_id="HYG-GCP-TLS-001",
            title=f"SSL policy allows {min_tls.replace('_', ' ', 1).replace('_', '.')}"
            f": {asset.name}",
            severity=Severity.HIGH if in_use else Severity.LOW,
            quantum_risk=QuantumRisk.HIGH,
            description="The minimum TLS version is below 1.2. TLS 1.0 and 1.1 are "
            "deprecated (RFC 8996) and cannot carry post-quantum key exchange, which "
            "exists only in TLS 1.3." + _default_note(asset) + _used_by(asset),
            recommendation="Attach an SSL policy with minimum TLS 1.2 and the MODERN or "
            "RESTRICTED profile: gcloud compute ssl-policies create NAME --profile MODERN "
            "--min-tls-version 1.2, then gcloud compute target-https-proxies update PROXY "
            "--ssl-policy NAME.",
            properties={"project": asset.properties.get("project")},
        )
    ]


@gcp_rule
def policy_rsa_kex(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.TLS_POLICY or not asset.properties.get("rsa_key_exchange_suites"):
        return []
    in_use = bool(asset.properties.get("used_by"))
    return [
        _f(
            asset,
            rule_id="PQC-GCP-TLS-002",
            title=f"SSL policy allows TLS 1.2 RSA key exchange: {asset.name}",
            severity=Severity.HIGH if in_use else Severity.LOW,
            quantum_risk=QuantumRisk.HIGH,
            description="Static RSA key exchange (TLS_RSA_* suites) has no forward secrecy: "
            "anyone who records the traffic and later gets the private key, classically or "
            "with a quantum computer, can decrypt all of it."
            + _default_note(asset)
            + _used_by(asset),
            recommendation="Use the MODERN or RESTRICTED profile (or a CUSTOM profile "
            "without TLS_RSA_* features), so only ECDHE key exchange is offered in TLS 1.2 "
            "and TLS 1.3 clients can negotiate hybrid post-quantum key exchange.",
            properties={"project": asset.properties.get("project")},
        )
    ]


@gcp_rule
def policy_3des(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.TLS_POLICY or not asset.properties.get("triple_des_suites"):
        return []
    in_use = bool(asset.properties.get("used_by"))
    return [
        _f(
            asset,
            rule_id="HYG-GCP-CIPHER-001",
            title=f"SSL policy allows 3DES: {asset.name}",
            severity=Severity.MEDIUM if in_use else Severity.LOW,
            quantum_risk=QuantumRisk.LOW,
            description="3DES has 64-bit blocks (Sweet32) and is deprecated."
            + _default_note(asset)
            + _used_by(asset),
            recommendation="Use the MODERN or RESTRICTED profile, which leave 3DES out.",
            properties={"project": asset.properties.get("project")},
        )
    ]


# --------------------------------------------------------------------------- Cloud SQL


_DB_RULE = {
    "cloud-sql": (
        "HYG-GCP-SQL-001",
        "Cloud SQL",
        "gcloud sql instances patch INSTANCE --ssl-mode=ENCRYPTED_ONLY",
        "Cloud SQL Auth Proxy or connectors",
    ),
    "alloydb": (
        "HYG-GCP-ALLOYDB-001",
        "AlloyDB",
        "gcloud alloydb instances update INSTANCE "
        "--cluster CLUSTER --region REGION --ssl-mode=ENCRYPTED_ONLY",
        "AlloyDB Auth Proxy or language connectors",
    ),
}


@gcp_rule
def sql_plaintext(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.DATABASE:
        return []
    service = asset.properties.get("service", "cloud-sql")
    if service not in _DB_RULE or asset.properties.get("ssl_mode") != (
        "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    ):
        return []
    rule_id, product, fix, proxy = _DB_RULE[service]
    public = asset.properties.get("public_ip")
    return [
        _f(
            asset,
            rule_id=rule_id,
            title=f"{product} accepts unencrypted connections: {asset.name}",
            severity=Severity.HIGH if public else Severity.MEDIUM,
            quantum_risk=QuantumRisk.NONE,
            description="sslMode is ALLOW_UNENCRYPTED_AND_ENCRYPTED, so clients may connect "
            "without TLS and the data then crosses the network in plaintext"
            + (", and the instance has a public IP." if public else ".")
            + f" Connections through the {proxy} are encrypted either way.",
            recommendation=f"Set sslMode to ENCRYPTED_ONLY: {fix}. Clients should verify "
            "the server certificate.",
            properties={"project": asset.properties.get("project")},
        )
    ]


@gcp_rule
def redis_plaintext(asset: Asset) -> list[Finding]:
    if (
        asset.type != AssetType.DATABASE
        or asset.properties.get("service") != "memorystore-redis"
        or asset.properties.get("encrypted_in_transit")
    ):
        return []
    return [
        _f(
            asset,
            rule_id="HYG-GCP-REDIS-001",
            title=f"Memorystore Redis without in-transit encryption: {asset.name}",
            severity=Severity.MEDIUM,
            quantum_risk=QuantumRisk.NONE,
            description="Transit encryption is off (the default when the instance was "
            "created without it), so cached data, and the AUTH string if one is used, cross "
            "the VPC in plaintext. Memorystore is reachable only from the VPC, which limits "
            "but does not remove the exposure.",
            recommendation="Transit encryption can only be chosen when the instance is "
            "created: create a new one with --transit-encryption-mode=server-authentication "
            "(clusters: --transit-encryption-mode=server-authentication), point clients at it "
            "with TLS and the server CA, then delete the old one.",
            properties={"project": asset.properties.get("project")},
        )
    ]


# --------------------------------------------------------------------------- Cloud KMS


@gcp_rule
def kms_keys(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.KEY or asset.properties.get("kind") != "cloud-kms":
        return []
    if asset.properties.get("live_versions") == 0:
        return []  # every version destroyed or scheduled for destruction: nothing to fix
    use = asset.crypto_uses[0]
    alg = asset.properties.get("kms_algorithm", "")
    purpose = asset.properties.get("kms_purpose", "")
    project = {"project": asset.properties.get("project")}
    out = []
    if use.quantum_risk == QuantumRisk.NONE and purpose != "ENCRYPT_DECRYPT":
        out.append(
            _f(
                asset,
                rule_id="PQC-GCP-KMS-PQ-001",
                title=f"Post-quantum KMS key: {alg}",
                severity=Severity.INFO,
                quantum_risk=QuantumRisk.NONE,
                description="This Cloud KMS key uses a post-quantum algorithm. Listed so "
                "the inventory shows where migration has already happened.",
                recommendation="None needed.",
                properties=project,
            )
        )
    elif use.quantum_risk == QuantumRisk.HIGH:
        out.append(
            _f(
                asset,
                rule_id="PQC-GCP-KMS-001",
                title=f"KMS key decrypts with RSA (key transport): {alg}",
                severity=Severity.HIGH,
                quantum_risk=QuantumRisk.HIGH,
                description="An ASYMMETRIC_DECRYPT key: data or keys encrypted to its RSA "
                "public key today can be recorded and decrypted later by a quantum computer "
                "(harvest now, decrypt later).",
                recommendation="Find what is encrypted to this key and for how long it must "
                "stay secret. Prefer symmetric envelope encryption (AES-256 KMS keys), or a "
                "post-quantum KEM key (ML-KEM / X-Wing) where Cloud KMS offers it.",
                properties=project,
            )
        )
    elif use.quantum_risk == QuantumRisk.MEDIUM:
        out.append(
            _f(
                asset,
                rule_id="PQC-GCP-KMS-002",
                title=f"KMS signing key uses classical {use.algorithm}",
                severity=Severity.LOW,
                quantum_risk=QuantumRisk.MEDIUM,
                description="An ASYMMETRIC_SIGN key with a classical algorithm. Forging needs "
                "a quantum computer at the time of the attack; long-lived signing keys "
                "(code signing, roots, long-lived tokens) need a migration plan.",
                recommendation="Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) "
                "keys, which Cloud KMS offers, once the verifiers of these signatures "
                "support them.",
                properties=project,
            )
        )
    if purpose == "ENCRYPT_DECRYPT":
        days = asset.properties.get("rotation_days")
        if days is None or days > 365:
            out.append(
                _f(
                    asset,
                    rule_id="HYG-GCP-KMS-001",
                    title="KMS encryption key has no automatic rotation"
                    if days is None
                    else f"KMS encryption key rotates only every {int(days)} days",
                    severity=Severity.LOW,
                    quantum_risk=QuantumRisk.NONE,
                    description="Without regular rotation, one key version protects an "
                    "ever-growing amount of data.",
                    recommendation="Set a rotation period of 90 to 365 days: gcloud kms keys "
                    "update KEY --rotation-period=90d --next-rotation-time=...",
                    properties=project,
                )
            )
    return out


# --------------------------------------------------------------------------- service-account keys


@gcp_rule
def sa_keys(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.KEY or asset.properties.get("kind") != "service-account-key":
        return []
    use = asset.crypto_uses[0]
    age = asset.properties.get("age_days")
    disabled = asset.properties.get("disabled")
    small = (use.key_size or 2048) < 2048
    if disabled:
        severity = Severity.LOW
    elif small or (age or 0) > 90:
        severity = Severity.HIGH
    else:
        severity = Severity.MEDIUM
    age_txt = f"{age} days old" if age is not None else "of unknown age"
    return [
        _f(
            asset,
            rule_id="HYG-GCP-SAKEY-001",
            title=f"User-managed service-account key ({use.parameters.get('key_algorithm')}, "
            f"{age_txt}){' - disabled' if disabled else ''}",
            severity=severity,
            quantum_risk=QuantumRisk.MEDIUM,
            description="A downloadable RSA private key for "
            f"{asset.properties.get('service_account')} exists outside Google's control. "
            "Anyone who holds it can act as the service account until it is deleted. It is "
            "also a classical RSA signing key." + (" The key is only 1024 bits." if small else ""),
            recommendation="Replace it with keyless authentication (workload identity "
            "federation, attached service accounts or impersonation) and delete the key; "
            "if a key is unavoidable, rotate it within 90 days.",
            properties={"project": asset.properties.get("project")},
        )
    ]


def evaluate_gcp(assets: list[Asset]) -> list[Finding]:
    return [f for asset in assets for r in GCP_RULES for f in r(asset)]
