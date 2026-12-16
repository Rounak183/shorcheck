"""Rules for AWS configuration.

Same families and risk classes as the other rules. ACM and IAM certificates are
ordinary CERTIFICATE assets, so the shared certificate rules (``PQC-CERT-001``,
``HYG-CERT-001``, ``HYG-CERT-003``) apply to them as well.

Unlike Google Cloud, AWS makes post-quantum key exchange a setting on load
balancers and API Gateway (the ``...PQ...`` security policies, opt-in since
2025), so a policy without it is a finding when something uses it. CloudFront
offers it under every policy.
"""

from __future__ import annotations

from collections.abc import Callable

from ..model import Asset, AssetType, Finding, QuantumRisk, Severity
from .collectors import TLS_RANK

AwsRule = Callable[[Asset], list[Finding]]
AWS_RULES: list[AwsRule] = []

ELB_PQ_POLICY = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
APIGW_PQ_POLICY = "SecurityPolicy_TLS13_1_2_PQ_2025_09"


def aws_rule(fn: AwsRule) -> AwsRule:
    AWS_RULES.append(fn)
    return fn


def _f(asset: Asset, **kw) -> Finding:
    props = {"account": asset.properties.get("account"), "region": asset.properties.get("region")}
    return Finding(
        asset_id=asset.id, owner=asset.owner, evidence=list(asset.evidence), properties=props, **kw
    )


def _used_by(asset: Asset) -> str:
    used = asset.properties.get("used_by") or []
    if not used:
        return " Nothing uses it right now."
    more = f" and {len(used) - 5} more" if len(used) > 5 else ""
    return f" Used by: {', '.join(used[:5])}{more}."


def _fix_policy(asset: Asset) -> str:
    service = asset.properties.get("service")
    if service == "elb":
        return (
            f"Switch the listeners to {ELB_PQ_POLICY} (TLS 1.2 and 1.3, ECDHE only, hybrid "
            "post-quantum key exchange): aws elbv2 modify-listener --listener-arn ARN "
            f"--ssl-policy {ELB_PQ_POLICY}. Its FIPS variant is "
            "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09."
        )
    if service == "elb-classic":
        return (
            "Classic Load Balancers cannot offer post-quantum key exchange. Migrate to an "
            f"Application or Network Load Balancer with {ELB_PQ_POLICY}; until then attach "
            "ELBSecurityPolicy-TLS-1-2-2017-01 as the reference policy."
        )
    if service == "cloudfront":
        return (
            "Set the distribution's security policy to TLSv1.2_2021 or newer "
            "(TLSv1.2_2025, TLSv1.3_2025); with the default *.cloudfront.net certificate, "
            "add a custom domain and certificate first."
        )
    if service == "apigateway":
        return (
            f"Use {APIGW_PQ_POLICY} on REST API custom domains: aws apigateway "
            "update-domain-name --domain-name NAME --patch-operations "
            f"op=replace,path=/securityPolicy,value={APIGW_PQ_POLICY} (set endpointAccessMode "
            "to BASIC first, then STRICT). HTTP APIs only offer TLS_1_2; serve them through "
            "a REST custom domain or CloudFront to get post-quantum key exchange."
        )
    return "Use a security policy with minimum TLS 1.2 and post-quantum key exchange."


def _severity(asset: Asset, high: Severity) -> Severity:
    return high if asset.properties.get("used_by") else Severity.LOW


# --------------------------------------------------------------------------- TLS policies


@aws_rule
def policy_min_tls(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.TLS_POLICY or not asset.properties.get("service"):
        return []
    min_tls = asset.properties.get("min_tls_version", "TLS 1.2")
    if TLS_RANK.get(min_tls, 2) >= 2:
        return []
    note = asset.properties.get("note") or ""
    return [
        _f(
            asset,
            rule_id="HYG-AWS-TLS-001",
            title=f"TLS policy allows {min_tls}: {asset.name}",
            severity=_severity(asset, Severity.HIGH),
            quantum_risk=QuantumRisk.HIGH,
            description=f"The minimum version is {min_tls}. TLS 1.0 and 1.1 are deprecated "
            "(RFC 8996) and cannot carry post-quantum key exchange, which exists only in "
            "TLS 1.3." + (f" {note}" if note else "") + _used_by(asset),
            recommendation=_fix_policy(asset),
        )
    ]


@aws_rule
def policy_rsa_kex(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.TLS_POLICY or not asset.properties.get("service"):
        return []
    suites = asset.properties.get("rsa_key_exchange_suites") or []
    if not suites:
        return []
    shown = ", ".join(suites[:4]) + (f" and {len(suites) - 4} more" if len(suites) > 4 else "")
    return [
        _f(
            asset,
            rule_id="PQC-AWS-TLS-002",
            title=f"TLS policy allows RSA key exchange: {asset.name}",
            severity=_severity(asset, Severity.HIGH),
            quantum_risk=QuantumRisk.HIGH,
            description="Static RSA key exchange suites (" + shown + ") have no forward "
            "secrecy: anyone who records the traffic and later gets the private key, "
            "classically or with a quantum computer, can decrypt all of it." + _used_by(asset),
            recommendation=_fix_policy(asset),
        )
    ]


@aws_rule
def policy_3des(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.TLS_POLICY or not asset.properties.get("service"):
        return []
    if not asset.properties.get("triple_des_suites"):
        return []
    return [
        _f(
            asset,
            rule_id="HYG-AWS-CIPHER-001",
            title=f"TLS policy allows 3DES: {asset.name}",
            severity=_severity(asset, Severity.MEDIUM),
            quantum_risk=QuantumRisk.LOW,
            description="3DES has 64-bit blocks (Sweet32) and is deprecated." + _used_by(asset),
            recommendation=_fix_policy(asset),
        )
    ]


@aws_rule
def policy_no_pq(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.TLS_POLICY or asset.properties.get("pq") is not False:
        return []
    if not asset.properties.get("used_by"):
        return []
    return [
        _f(
            asset,
            rule_id="PQC-AWS-TLS-001",
            title=f"No post-quantum key exchange: {asset.name}",
            severity=Severity.MEDIUM,
            quantum_risk=QuantumRisk.HIGH,
            description="This security policy offers only classical key exchange (ECDHE), so "
            "traffic recorded today can be decrypted once a large quantum computer exists "
            "(harvest now, decrypt later). On AWS, hybrid post-quantum key exchange "
            "(X25519MLKEM768) is opt-in through the ...PQ... security policies." + _used_by(asset),
            recommendation=_fix_policy(asset),
        )
    ]


# --------------------------------------------------------------------------- CloudFront origins


@aws_rule
def cloudfront_origins(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.LB_FRONTEND or asset.properties.get("service") != "cloudfront":
        return []
    out = []
    origins = asset.properties.get("origins", [])
    plain = [
        o
        for o in origins
        if o.get("protocol_policy") == "http-only" and ".s3-website" not in (o.get("domain") or "")
    ]
    website = [
        o
        for o in origins
        if o.get("protocol_policy") == "http-only" and ".s3-website" in (o.get("domain") or "")
    ]
    if website:
        out.append(
            _f(
                asset,
                rule_id="HYG-AWS-CF-ORIGIN-003",
                title=f"CloudFront fetches from an S3 website endpoint over plain HTTP: "
                f"{asset.name}",
                severity=Severity.MEDIUM,
                quantum_risk=QuantumRisk.NONE,
                description="Origin "
                + ", ".join(o["domain"] for o in website[:3])
                + " is an S3 static website endpoint, which only speaks HTTP, so requests and "
                "responses between CloudFront and S3 are not encrypted (and cannot be, with "
                "this kind of origin). Viewers still get HTTPS.",
                recommendation="Use the bucket's REST endpoint as an S3 origin with Origin "
                "Access Control (HTTPS, bucket not public), and a CloudFront Function for "
                "index documents or redirects; or accept it if the content is public anyway.",
            )
        )
    if plain:
        out.append(
            _f(
                asset,
                rule_id="HYG-AWS-CF-ORIGIN-001",
                title=f"CloudFront talks to its origin without TLS: {asset.name}",
                severity=Severity.HIGH,
                quantum_risk=QuantumRisk.NONE,
                description="Origin protocol policy http-only for "
                + ", ".join(o["domain"] for o in plain[:3])
                + ": requests and responses travel unencrypted between CloudFront and the "
                "origin.",
                recommendation="Set the origin protocol policy to https-only, with minimum "
                "origin SSL protocol TLSv1.2.",
            )
        )
    old = [
        o
        for o in asset.properties.get("origins", [])
        if o.get("protocol_policy") != "http-only"
        and {"SSLv3", "TLSv1", "TLSv1.1"} & set(o.get("ssl_protocols") or [])
    ]
    if old:
        out.append(
            _f(
                asset,
                rule_id="HYG-AWS-CF-ORIGIN-002",
                title=f"CloudFront allows TLS below 1.2 to its origin: {asset.name}",
                severity=Severity.MEDIUM,
                quantum_risk=QuantumRisk.HIGH,
                description="Origin SSL protocols include "
                + ", ".join(
                    sorted(
                        {p for o in old for p in o["ssl_protocols"]} & {"SSLv3", "TLSv1", "TLSv1.1"}
                    )
                )
                + " for "
                + ", ".join(o["domain"] for o in old[:3])
                + ".",
                recommendation="Allow only TLSv1.2 as origin SSL protocol, and make the "
                "origin support TLS 1.3.",
            )
        )
    return out


# --------------------------------------------------------------------------- RDS


@aws_rule
def rds_tls(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.DATABASE or "engine" not in asset.properties:
        return []
    out = []
    p = asset.properties
    if p.get("tls_enforced") is False:
        public = p.get("public_ip")
        out.append(
            _f(
                asset,
                rule_id="HYG-AWS-RDS-001",
                title=f"Database accepts unencrypted connections: {asset.name}",
                severity=Severity.HIGH if public else Severity.MEDIUM,
                quantum_risk=QuantumRisk.NONE,
                description=f"{p.get('tls_parameter')} = {p.get('tls_parameter_value')} in "
                f"parameter group {p.get('parameter_group')}, so clients may connect without "
                "TLS and the data then crosses the network in plaintext"
                + (", and the instance is publicly accessible." if public else "."),
                recommendation=f"Set {p.get('tls_parameter')} to 1 (ON) in a custom "
                "parameter group and make clients verify the server certificate "
                "(sslmode=verify-full / ssl-mode=VERIFY_IDENTITY).",
            )
        )
    if p.get("ca_expired"):
        out.append(
            _f(
                asset,
                rule_id="HYG-AWS-RDS-002",
                title=f"Database uses an expired server CA ({p.get('ca_identifier')}): "
                f"{asset.name}",
                severity=Severity.HIGH,
                quantum_risk=QuantumRisk.NONE,
                description="rds-ca-2019 expired on 22 August 2024. Clients that verify the "
                "server certificate fail, which pushes teams to turn verification off.",
                recommendation="Rotate to rds-ca-rsa2048-g1 (or rds-ca-ecc384-g1): aws rds "
                "modify-db-instance --db-instance-identifier ID --ca-certificate-identifier "
                "rds-ca-rsa2048-g1, and update the CA bundle on clients.",
            )
        )
    return out


# --------------------------------------------------------------------------- S3


@aws_rule
def s3_tls(asset: Asset) -> list[Finding]:
    p = asset.properties
    if asset.type != AssetType.STORAGE or p.get("service") != "s3":
        return []
    if p.get("tls_required") is not False:
        return []  # required, or the policy could not be read (see the evidence)
    bucket = p.get("bucket", "BUCKET")
    return [
        _f(
            asset,
            rule_id="HYG-AWS-S3-001",
            title=f"S3 bucket accepts requests without TLS: {bucket}",
            severity=Severity.MEDIUM,
            quantum_risk=QuantumRisk.NONE,
            description="The bucket policy has no Deny for aws:SecureTransport = false, so "
            "S3 also answers plain-HTTP requests for this bucket (whenever its access rules "
            "allow the request at all). Data sent that way is not encrypted in transit. AWS "
            "SDKs use HTTPS by default; the risk is the clients and scripts that do not.",
            recommendation="Add a statement to the bucket policy: "
            '{"Sid": "TLSOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*", '
            f'"Resource": ["arn:aws:s3:::{bucket}", "arn:aws:s3:::{bucket}/*"], '
            '"Condition": {"Bool": {"aws:SecureTransport": "false"}}}. '
            'To also refuse old TLS, add {"NumericLessThan": {"s3:TlsVersion": "1.2"}}.',
        )
    ]


# --------------------------------------------------------------------------- KMS


@aws_rule
def kms_keys(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.KEY or asset.properties.get("kind") != "aws-kms":
        return []
    if asset.properties.get("live_versions") == 0:
        return []  # pending deletion: nothing to fix
    use = asset.crypto_uses[0]
    spec = asset.properties.get("kms_algorithm", "")
    usage = asset.properties.get("kms_purpose", "")
    out = []
    if use.quantum_risk == QuantumRisk.NONE and spec.startswith(("ML_", "ML-")):
        out.append(
            _f(
                asset,
                rule_id="PQC-AWS-KMS-PQ-001",
                title=f"Post-quantum KMS key: {spec}",
                severity=Severity.INFO,
                quantum_risk=QuantumRisk.NONE,
                description="This KMS key uses a post-quantum algorithm. Listed so the "
                "inventory shows where migration has already happened.",
                recommendation="None needed.",
            )
        )
    elif use.quantum_risk == QuantumRisk.HIGH:
        agreement = usage == "KEY_AGREEMENT"
        out.append(
            _f(
                asset,
                rule_id="PQC-AWS-KMS-001",
                title=f"KMS key {'agrees keys with ECDH' if agreement else 'decrypts with ' + spec.split('_')[0]}: {spec}",
                severity=Severity.HIGH,
                quantum_risk=QuantumRisk.HIGH,
                description=(
                    "A KEY_AGREEMENT key: shared secrets derived with it"
                    if agreement
                    else f"An {usage} key: data or keys encrypted to its public key"
                )
                + " today can be recorded and recovered later by a quantum computer (harvest "
                "now, decrypt later).",
                recommendation="Find what depends on this key and how long it must stay "
                "secret. Prefer symmetric envelope encryption (SYMMETRIC_DEFAULT keys) or an "
                "ML-KEM key (ML_KEM_768, ENCAPSULATE_DECAPSULATE), which AWS KMS offers.",
            )
        )
    elif use.quantum_risk == QuantumRisk.MEDIUM:
        out.append(
            _f(
                asset,
                rule_id="PQC-AWS-KMS-002",
                title=f"KMS signing key uses classical {use.algorithm}",
                severity=Severity.LOW,
                quantum_risk=QuantumRisk.MEDIUM,
                description="A SIGN_VERIFY key with a classical algorithm. Forging needs a "
                "quantum computer at the time of the attack; long-lived signing keys (code "
                "signing, roots, long-lived tokens) need a migration plan.",
                recommendation="Plan a move to ML-DSA keys (ML_DSA_65), which AWS KMS offers, "
                "once the verifiers of these signatures support them.",
            )
        )
    if (
        spec == "SYMMETRIC_DEFAULT"
        and asset.properties.get("key_manager") == "CUSTOMER"
        and asset.properties.get("rotation_checked")
        and asset.properties.get("rotation_days") is None
    ):
        out.append(
            _f(
                asset,
                rule_id="HYG-AWS-KMS-001",
                title="KMS encryption key has no automatic rotation",
                severity=Severity.LOW,
                quantum_risk=QuantumRisk.NONE,
                description="Without regular rotation, one key version protects an "
                "ever-growing amount of data.",
                recommendation="Enable rotation: aws kms enable-key-rotation --key-id ID "
                "--rotation-period-in-days 365.",
            )
        )
    return out


# --------------------------------------------------------------------------- EC2 key pairs


@aws_rule
def ec2_key_pairs(asset: Asset) -> list[Finding]:
    if asset.type != AssetType.KEY or asset.properties.get("kind") != "ec2-key-pair":
        return []
    rsa = asset.properties.get("key_type") == "rsa"
    age = asset.properties.get("age_days")
    return [
        _f(
            asset,
            rule_id="PQC-AWS-SSHKEY-001",
            title=f"EC2 SSH key pair uses classical {'RSA' if rsa else 'Ed25519'}"
            + (f" ({age} days old)" if age is not None else ""),
            severity=Severity.LOW if rsa else Severity.INFO,
            quantum_risk=QuantumRisk.MEDIUM,
            description="A long-lived SSH key pair: whoever holds the private key can log in "
            "to instances launched with it. SSH host and user keys are classical signatures; "
            "post-quantum SSH user keys are not available yet."
            + (" RSA keys are also used with SHA-1 by old clients." if rsa else ""),
            recommendation="Prefer EC2 Instance Connect or Systems Manager Session Manager "
            "over long-lived key pairs, delete key pairs nobody uses, and use ed25519 where a "
            "key pair is needed.",
        )
    ]


def evaluate_aws(assets: list[Asset]) -> list[Finding]:
    return [f for asset in assets for r in AWS_RULES for f in r(asset)]
