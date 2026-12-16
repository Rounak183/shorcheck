"""Collectors: read one AWS account's crypto configuration into inventory assets.

Each collector reads one kind of resource with read-only API calls (``Describe*``,
``List*``, ``Get*``) in every selected region and returns assets. A collector that
cannot run in a region (no permission, region not enabled) does not stop the
others: its status per region is recorded on the account asset.

Only metadata is recorded: policy names and settings, algorithm names, key sizes,
dates and resource names. Certificates are read for their public metadata; no
private key, secret or key material is ever requested.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..model import (
    Asset,
    AssetType,
    CryptoUse,
    Evidence,
    Owner,
    OwnerKind,
    Purpose,
    QuantumRisk,
    utc_now,
)
from .client import ApiError, AwsClient

GLOBAL = "global"  # CloudFront and IAM live in us-east-1 but are account-wide
GLOBAL_API_REGION = "us-east-1"

# The read-only permissions the collectors need (also in deploy/aws/).
PERMISSIONS = [
    "ec2:DescribeRegions",
    "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:DescribeListenerCertificates",
    "elasticloadbalancing:DescribeSSLPolicies",
    "elasticloadbalancing:DescribeLoadBalancerPolicies",
    "cloudfront:ListDistributions",
    "apigateway:GET",
    "acm:ListCertificates",
    "acm:DescribeCertificate",
    "iam:ListServerCertificates",
    "iam:GetServerCertificate",
    "kms:ListKeys",
    "kms:ListAliases",
    "kms:DescribeKey",
    "kms:GetKeyRotationStatus",
    "rds:DescribeDBInstances",
    "rds:DescribeDBClusters",
    "rds:DescribeDBParameters",
    "rds:DescribeDBClusterParameters",
    "ec2:DescribeKeyPairs",
    "s3:ListAllMyBuckets",
    "s3:GetBucketLocation",
    "s3:GetBucketPolicy",
    "s3:GetEncryptionConfiguration",
    "dynamodb:ListTables",
    "dynamodb:DescribeTable",
]

_TLS = {
    "SSLv3": "SSL 3.0",
    "TLSv1": "TLS 1.0",
    "TLSv1.1": "TLS 1.1",
    "TLSv1.2": "TLS 1.2",
    "TLSv1.3": "TLS 1.3",
}
TLS_RANK = {"SSL 3.0": -1, "TLS 1.0": 0, "TLS 1.1": 1, "TLS 1.2": 2, "TLS 1.3": 3}

# Since September 2025 CloudFront offers hybrid post-quantum key exchange to
# viewers under every security policy, without any setting.
CLOUDFRONT_PQ_NOTE = (
    "CloudFront negotiates hybrid post-quantum key exchange with viewers that offer it, "
    "under every security policy (AWS, September 2025)."
)


@dataclass
class Context:
    client: AwsClient
    account: str
    owner: Owner
    regions: list[str]
    ts: str = field(default_factory=utc_now)
    status: dict[str, dict[str, Any]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def aid(self, region: str, kind: str, name: str) -> str:
        return f"aws:{self.account}:{region}:{kind}:{name}"

    def evidence(self, method: str, target: str, result: dict[str, Any], command: str) -> Evidence:
        return Evidence(
            method=method, target=target, timestamp=self.ts, result=result, command=command
        )

    def base_props(self, region: str, **kw: Any) -> dict[str, Any]:
        return {
            "account": self.account,
            "region": region,
            "location_uri": f"aws://{self.account}/{region}",
            **kw,
        }


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    return str(value or "")


def _age_days(value: Any, now: datetime | None = None) -> int | None:
    text = _iso(value)
    if not text:
        return None
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return ((now or datetime.now(timezone.utc)) - t).days


def _profile_flag(ctx: Context) -> str:
    return f" --profile {ctx.client.profile}" if ctx.client.profile else ""


# --------------------------------------------------------------------------- TLS policies


def tls_policy_asset(
    ctx: Context,
    region: str,
    asset_id: str,
    name: str,
    *,
    service: str,
    policy_name: str,
    protocols: list[str],
    ciphers: list[str] | None,
    pq: bool | None,
    ev: Evidence,
    note: str = "",
) -> Asset:
    """A TLS_POLICY asset. ``ciphers`` None means the policy's suites are not readable."""
    versions = sorted((_TLS.get(p, p) for p in protocols), key=lambda v: TLS_RANK.get(v, 9))
    min_tls = versions[0] if versions else "TLS 1.2"
    suites = ciphers or []
    rsa_kex = [c for c in suites if not c.startswith(("ECDHE", "DHE", "TLS_")) and "-" in c]
    tdes = [c for c in suites if "DES-CBC3" in c or "3DES" in c]
    asset = Asset(
        id=asset_id,
        type=AssetType.TLS_POLICY,
        name=name,
        owner=ctx.owner,
        evidence=[ev],
        properties=ctx.base_props(
            region,
            service=service,
            policy_name=policy_name,
            min_tls_version=min_tls,
            protocols=versions,
            enabled_features=suites,
            ciphers_known=ciphers is not None,
            rsa_key_exchange_suites=rsa_kex,
            triple_des_suites=tdes,
            pq=pq,
            note=note,
            used_by=[],
        ),
    )
    asset.crypto_uses.append(
        CryptoUse(
            algorithm=min_tls,
            purpose=Purpose.PROTOCOL,
            protocol="TLS",
            parameters={"role": "minimum version", "policy": policy_name},
            quantum_risk=QuantumRisk.HIGH if TLS_RANK.get(min_tls, 2) < 2 else QuantumRisk.LOW,
            evidence=[ev],
        )
    )
    if pq:
        asset.crypto_uses.append(
            CryptoUse(
                algorithm="X25519MLKEM768",
                purpose=Purpose.KEY_EXCHANGE,
                protocol="TLSv1.3",
                parameters={"source": "policy"},
                quantum_risk=QuantumRisk.NONE,
                evidence=[ev],
            )
        )
    if rsa_kex:
        asset.crypto_uses.append(
            CryptoUse(
                algorithm="RSA key transport",
                purpose=Purpose.KEY_EXCHANGE,
                protocol="TLSv1.2",
                parameters={"suites": rsa_kex},
                quantum_risk=QuantumRisk.HIGH,
                evidence=[ev],
            )
        )
    if tdes:
        asset.crypto_uses.append(
            CryptoUse(
                algorithm="3DES",
                purpose=Purpose.SYMMETRIC,
                protocol="TLS",
                key_size=112,
                parameters={"suites": tdes},
                quantum_risk=QuantumRisk.LOW,
                evidence=[ev],
            )
        )
    return asset


def frontend_asset(
    ctx: Context,
    region: str,
    asset_id: str,
    name: str,
    *,
    service: str,
    host: str,
    port: int,
    public: bool,
    policy: Asset | None,
    cert_refs: list[str],
    ev: Evidence,
    scheme: str | None = None,
    **extra: Any,
) -> Asset:
    fe = Asset(
        id=asset_id,
        type=AssetType.LB_FRONTEND,
        name=name,
        owner=ctx.owner,
        evidence=[ev],
        properties=ctx.base_props(
            region,
            service=service,
            host=host,
            port=port,
            scheme=scheme or ("internet-facing" if public else "internal"),
            ssl_policy=policy.id if policy else None,
            certificate_refs=cert_refs,
            certificates=[],
            endpoint_uri=f"tls://{host}:{port}",
            **({"probe": f"shorcheck scan {host}:{port}"} if public and host else {}),
            **extra,
        ),
    )
    if policy:
        policy.properties["used_by"].append(name)
    return fe


# --------------------------------------------------------------------------- ELB (ALB / NLB)


def collect_elbv2(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    out: list[Asset] = []
    policies: dict[str, Asset] = {}
    lbs = list(c.pages("elbv2", region, "describe_load_balancers", "LoadBalancers"))
    for lb in lbs:
        listeners = c.pages(
            "elbv2",
            region,
            "describe_listeners",
            "Listeners",
            LoadBalancerArn=lb["LoadBalancerArn"],
        )
        for ls in listeners:
            if ls.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            pname = ls.get("SslPolicy") or "ELBSecurityPolicy-2016-08"
            if pname not in policies:
                pol = c.call("elbv2", region, "describe_ssl_policies", Names=[pname])
                p = (pol.get("SslPolicies") or [{}])[0]
                ciphers = [x["Name"] for x in sorted(p.get("Ciphers", []), key=_prio)]
                ev = ctx.evidence(
                    "aws:elasticloadbalancing.DescribeSSLPolicies",
                    f"{region}/{pname}",
                    {
                        "status": "ok",
                        "SslProtocols": p.get("SslProtocols", []),
                        "Ciphers": ciphers,
                        "SupportedLoadBalancerTypes": p.get("SupportedLoadBalancerTypes", []),
                    },
                    f"aws elbv2 describe-ssl-policies --names {pname} --region {region}"
                    + _profile_flag(ctx),
                )
                policies[pname] = tls_policy_asset(
                    ctx,
                    region,
                    ctx.aid(region, "elb-policy", pname),
                    f"{pname} ({region})",
                    service="elb",
                    policy_name=pname,
                    protocols=p.get("SslProtocols", []),
                    ciphers=ciphers,
                    pq="-PQ-" in pname.upper(),
                    ev=ev,
                )
            certs = [x["CertificateArn"] for x in ls.get("Certificates", [])]
            try:
                extra = c.pages(
                    "elbv2",
                    region,
                    "describe_listener_certificates",
                    "Certificates",
                    ListenerArn=ls["ListenerArn"],
                )
                certs += [x["CertificateArn"] for x in extra if x["CertificateArn"] not in certs]
            except ApiError:
                pass  # the default certificate is enough to go on
            ev = ctx.evidence(
                "aws:elasticloadbalancing.DescribeListeners",
                f"{region}/{lb['LoadBalancerName']}:{ls.get('Port')}",
                {
                    "status": "ok",
                    "Type": lb.get("Type"),
                    "Scheme": lb.get("Scheme"),
                    "DNSName": lb.get("DNSName"),
                    "Protocol": ls.get("Protocol"),
                    "Port": ls.get("Port"),
                    "SslPolicy": ls.get("SslPolicy"),
                    "AlpnPolicy": ls.get("AlpnPolicy"),
                    "Certificates": [_arn_tail(a) for a in certs],
                },
                f"aws elbv2 describe-listeners --load-balancer-arn {lb['LoadBalancerArn']} "
                f"--region {region}" + _profile_flag(ctx),
            )
            kind = {"application": "ALB", "network": "NLB"}.get(lb.get("Type", ""), "LB")
            out.append(
                frontend_asset(
                    ctx,
                    region,
                    ctx.aid(region, "listener", f"{lb['LoadBalancerName']}:{ls.get('Port')}"),
                    f"{kind} {lb['LoadBalancerName']} :{ls.get('Port')} ({region})",
                    service="elb",
                    host=lb.get("DNSName", ""),
                    port=int(ls.get("Port") or 443),
                    public=lb.get("Scheme") == "internet-facing",
                    policy=policies[pname],
                    cert_refs=certs,
                    ev=ev,
                    kind=kind,
                )
            )
    return out + list(policies.values())


def _prio(cipher: dict[str, Any]) -> int:
    return int(cipher.get("Priority") or 0)


def _arn_tail(arn: str) -> str:
    return arn.rsplit("/", 1)[-1] if arn else ""


# --------------------------------------------------------------------------- Classic ELB


_CLASSIC_SKIP = {"Server-Defined-Cipher-Order", "Reference-Security-Policy"}


def collect_classic_elb(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    out: list[Asset] = []
    for lb in c.pages("elb", region, "describe_load_balancers", "LoadBalancerDescriptions"):
        name = lb["LoadBalancerName"]
        tls = [
            ld
            for ld in lb.get("ListenerDescriptions", [])
            if (ld.get("Listener") or {}).get("Protocol", "").upper() in ("HTTPS", "SSL")
        ]
        if not tls:
            continue
        pols = c.call("elb", region, "describe_load_balancer_policies", LoadBalancerName=name).get(
            "PolicyDescriptions", []
        )
        by_name = {p["PolicyName"]: p for p in pols}
        for ld in tls:
            lst = ld["Listener"]
            neg = next(
                (
                    by_name[n]
                    for n in ld.get("PolicyNames", [])
                    if by_name.get(n, {}).get("PolicyTypeName") == "SSLNegotiationPolicyType"
                ),
                None,
            )
            attrs = {
                a["AttributeName"]: a.get("AttributeValue")
                for a in (neg or {}).get("PolicyAttributeDescriptions", [])
            }
            reference = attrs.get("Reference-Security-Policy") or (
                neg["PolicyName"] if neg else "(none: default ELBSecurityPolicy-2016-08)"
            )
            protocols = [
                k.removeprefix("Protocol-")
                for k, v in attrs.items()
                if k.startswith("Protocol-") and v == "true"
            ]
            ciphers = [
                k
                for k, v in attrs.items()
                if v == "true" and not k.startswith("Protocol-") and k not in _CLASSIC_SKIP
            ]
            known = bool(neg)
            ev = ctx.evidence(
                "aws:elasticloadbalancing.DescribeLoadBalancerPolicies",
                f"{region}/{name}:{lst.get('LoadBalancerPort')}",
                {
                    "status": "ok",
                    "DNSName": lb.get("DNSName"),
                    "Scheme": lb.get("Scheme"),
                    "Protocol": lst.get("Protocol"),
                    "Port": lst.get("LoadBalancerPort"),
                    "ReferenceSecurityPolicy": reference,
                    "Protocols": protocols,
                    "Ciphers": ciphers,
                },
                f"aws elb describe-load-balancer-policies --load-balancer-name {name} "
                f"--region {region}" + _profile_flag(ctx),
            )
            policy = tls_policy_asset(
                ctx,
                region,
                ctx.aid(region, "elb-classic-policy", f"{name}:{lst.get('LoadBalancerPort')}"),
                f"Classic ELB {name} :{lst.get('LoadBalancerPort')} policy {reference} ({region})",
                service="elb-classic",
                policy_name=reference,
                # Without a negotiation policy the classic ELB default allows TLS 1.0+.
                protocols=protocols if known else ["TLSv1", "TLSv1.1", "TLSv1.2"],
                ciphers=ciphers if known else None,
                pq=False,
                ev=ev,
                note="" if known else "No negotiation policy attached; the default applies.",
            )
            fe = frontend_asset(
                ctx,
                region,
                ctx.aid(region, "classic-listener", f"{name}:{lst.get('LoadBalancerPort')}"),
                f"Classic ELB {name} :{lst.get('LoadBalancerPort')} ({region})",
                service="elb-classic",
                host=lb.get("DNSName", ""),
                port=int(lst.get("LoadBalancerPort") or 443),
                public=lb.get("Scheme") == "internet-facing",
                policy=policy,
                cert_refs=[lst["SSLCertificateId"]] if lst.get("SSLCertificateId") else [],
                ev=ev,
                kind="Classic ELB",
            )
            out += [fe, policy]
    return out


# --------------------------------------------------------------------------- CloudFront


def _cloudfront_min(vc: dict[str, Any]) -> tuple[str, str]:
    """(policy name, minimum TLS version) for a distribution's viewer certificate."""
    if vc.get("CloudFrontDefaultCertificate"):
        # *.cloudfront.net certificate: CloudFront allows TLS 1.0 and up.
        return "(default *.cloudfront.net certificate)", "TLSv1"
    name = vc.get("MinimumProtocolVersion") or "TLSv1"
    m = re.match(r"(SSLv3|TLSv1(?:\.\d)?)", name)
    return name, m.group(1) if m else "TLSv1"


def collect_cloudfront(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    policies: dict[str, Asset] = {}
    out: list[Asset] = []
    for d in c.pages(
        "cloudfront", GLOBAL_API_REGION, "list_distributions", "DistributionList.Items"
    ):
        vc = d.get("ViewerCertificate") or {}
        pname, min_proto = _cloudfront_min(vc)
        if pname not in policies:
            ev = ctx.evidence(
                "aws:cloudfront.ListDistributions",
                f"cloudfront security policy {pname}",
                {"status": "ok", "MinimumProtocolVersion": pname, "note": CLOUDFRONT_PQ_NOTE},
                "aws cloudfront list-distributions --query "
                "'DistributionList.Items[].[Id,ViewerCertificate.MinimumProtocolVersion]'"
                + _profile_flag(ctx),
            )
            order = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
            protocols = order[order.index(min_proto) :] if min_proto in order else ["TLSv1.2"]
            policies[pname] = tls_policy_asset(
                ctx,
                GLOBAL,
                ctx.aid(GLOBAL, "cloudfront-policy", pname),
                f"CloudFront security policy {pname}",
                service="cloudfront",
                policy_name=pname,
                protocols=protocols,
                ciphers=None,
                pq=True,
                ev=ev,
                note=CLOUDFRONT_PQ_NOTE,
            )
        aliases = (d.get("Aliases") or {}).get("Items") or []
        host = aliases[0] if aliases else d.get("DomainName", "")
        refs = [r for r in (vc.get("ACMCertificateArn"), vc.get("IAMCertificateId")) if r]
        origins = []
        for o in (d.get("Origins") or {}).get("Items") or []:
            coc = o.get("CustomOriginConfig")
            if not coc:
                continue  # S3 / VPC origins: AWS-internal TLS
            origins.append(
                {
                    "id": o.get("Id"),
                    "domain": o.get("DomainName"),
                    "protocol_policy": coc.get("OriginProtocolPolicy"),
                    "ssl_protocols": (coc.get("OriginSslProtocols") or {}).get("Items") or [],
                }
            )
        ev = ctx.evidence(
            "aws:cloudfront.ListDistributions",
            f"distribution {d['Id']}",
            {
                "status": "ok",
                "DomainName": d.get("DomainName"),
                "Aliases": aliases[:10],
                "Enabled": d.get("Enabled"),
                "MinimumProtocolVersion": vc.get("MinimumProtocolVersion"),
                "SSLSupportMethod": vc.get("SSLSupportMethod"),
                "CloudFrontDefaultCertificate": bool(vc.get("CloudFrontDefaultCertificate")),
                "Certificate": _arn_tail(vc.get("ACMCertificateArn") or "")
                or vc.get("IAMCertificateId"),
                "CustomOrigins": origins,
            },
            f"aws cloudfront get-distribution-config --id {d['Id']}" + _profile_flag(ctx),
        )
        out.append(
            frontend_asset(
                ctx,
                GLOBAL,
                ctx.aid(GLOBAL, "cloudfront", d["Id"]),
                f"CloudFront {d['Id']} ({host})",
                service="cloudfront",
                host=host,
                port=443,
                public=bool(d.get("Enabled", True)),
                scheme=None if d.get("Enabled", True) else "disabled",
                policy=policies[pname],
                cert_refs=refs,
                ev=ev,
                kind="CloudFront",
                origins=origins,
            )
        )
    return out + list(policies.values())


# --------------------------------------------------------------------------- API Gateway


def _apigw_protocols(policy: str) -> list[str]:
    if policy == "TLS_1_0":
        return ["TLSv1", "TLSv1.1", "TLSv1.2"]
    if "TLS13_1_3" in policy:
        return ["TLSv1.3"]
    return ["TLSv1.2", "TLSv1.3"] if "TLS13" in policy else ["TLSv1.2"]


def collect_api_gateway(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    policies: dict[str, Asset] = {}
    out: list[Asset] = []
    domains: dict[str, dict[str, Any]] = {}
    for dn in c.pages("apigateway", region, "get_domain_names", "items"):
        types = (dn.get("endpointConfiguration") or {}).get("types") or ["EDGE"]
        domains[dn["domainName"]] = {
            "api": "REST",
            "policy": dn.get("securityPolicy") or "TLS_1_0",
            "endpoint": types[0],
            "certs": [r for r in (dn.get("regionalCertificateArn"), dn.get("certificateArn")) if r],
            "target": dn.get("regionalDomainName") or dn.get("distributionDomainName"),
            "access_mode": dn.get("endpointAccessMode"),
        }
    try:
        v2 = list(c.pages("apigatewayv2", region, "get_domain_names", "Items"))
    except ApiError:
        v2 = []
    for dn in v2:
        if dn["DomainName"] in domains:
            continue  # a REST domain, already read with its full policy name
        cfg = (dn.get("DomainNameConfigurations") or [{}])[0]
        domains[dn["DomainName"]] = {
            "api": "HTTP/WebSocket",
            "policy": cfg.get("SecurityPolicy") or "TLS_1_2",
            "endpoint": cfg.get("EndpointType") or "REGIONAL",
            "certs": [cfg["CertificateArn"]] if cfg.get("CertificateArn") else [],
            "target": cfg.get("ApiGatewayDomainName"),
            "access_mode": None,
        }
    for name, d in domains.items():
        pname = d["policy"]
        edge = d["endpoint"] == "EDGE"
        # Policies named ...PQ... use hybrid post-quantum key exchange. Edge-optimized
        # domains terminate TLS on CloudFront, so the name alone does not tell.
        pq: bool | None = True if "PQ" in pname else (None if edge else False)
        key = f"{pname}|{'edge' if edge else 'regional'}"
        if key not in policies:
            ev = ctx.evidence(
                "aws:apigateway.GetDomainNames",
                f"{region}/{pname}",
                {"status": "ok", "securityPolicy": pname, "endpointType": d["endpoint"]},
                f"aws apigateway get-domain-names --region {region} "
                "--query 'items[].[domainName,securityPolicy]'" + _profile_flag(ctx),
            )
            policies[key] = tls_policy_asset(
                ctx,
                region,
                ctx.aid(region, "apigw-policy", key.replace("|", "-")),
                f"API Gateway {pname}{' (edge)' if edge else ''} ({region})",
                service="apigateway",
                policy_name=pname,
                protocols=_apigw_protocols(pname),
                ciphers=None,
                pq=pq,
                ev=ev,
                note="Edge-optimized: TLS ends at CloudFront." if edge else "",
            )
        ev = ctx.evidence(
            "aws:apigateway.GetDomainNames",
            f"{region}/{name}",
            {
                "status": "ok",
                "api": d["api"],
                "securityPolicy": pname,
                "endpointType": d["endpoint"],
                "endpointAccessMode": d["access_mode"],
                "target": d["target"],
                "certificates": [_arn_tail(a) for a in d["certs"]],
            },
            f"aws apigateway get-domain-name --domain-name {name} --region {region}"
            + _profile_flag(ctx),
        )
        out.append(
            frontend_asset(
                ctx,
                region,
                ctx.aid(region, "apigw-domain", name),
                f"API Gateway {name} ({d['api']}, {region})",
                service="apigateway",
                host=name,
                port=443,
                public=d["endpoint"] != "PRIVATE",
                policy=policies[key],
                cert_refs=d["certs"],
                ev=ev,
                kind=f"API Gateway {d['api']}",
                api_type=d["api"],
                endpoint_type=d["endpoint"],
            )
        )
    return out + list(policies.values())


# --------------------------------------------------------------------------- certificates

ACM_KEY_TYPES = [
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
]
_CURVES = {
    "prime256v1": ("secp256r1", 256),
    "secp384r1": ("secp384r1", 384),
    "secp521r1": ("secp521r1", 521),
}


def _acm_key(alg: str) -> tuple[str, int | None, dict[str, Any]]:
    m = re.match(r"RSA[-_](\d+)", alg or "")
    if m:
        return "RSA", int(m.group(1)), {}
    m = re.match(r"EC[-_](\w+)", alg or "")
    if m:
        curve, size = _CURVES.get(m.group(1), (m.group(1), None))
        return "ECDSA", size, {"curve": curve}
    return alg or "unknown", None, {}


def _acm_signature(sig: str) -> str:
    m = re.match(r"SHA(\d+)WITH(RSA|ECDSA)", (sig or "").upper())
    if not m:
        return sig or "unknown"
    bits, kind = m.groups()
    return f"sha{bits}WithRSAEncryption" if kind == "RSA" else f"ecdsa-with-SHA{bits}"


def collect_acm(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    summaries = list(
        c.pages(
            "acm",
            region,
            "list_certificates",
            "CertificateSummaryList",
            Includes={"keyTypes": ACM_KEY_TYPES},
        )
    )

    def describe(s: dict[str, Any]) -> dict[str, Any]:
        try:
            return c.call(
                "acm", region, "describe_certificate", CertificateArn=s["CertificateArn"]
            )["Certificate"]
        except ApiError:
            return s

    with ThreadPoolExecutor(max_workers=6) as pool:
        details = list(pool.map(describe, summaries))
    out = []
    for cert in details:
        arn = cert["CertificateArn"]
        if not cert.get("NotAfter"):
            continue  # pending validation, failed: no certificate yet
        algo, size, params = _acm_key(cert.get("KeyAlgorithm", ""))
        sig = _acm_signature(cert.get("SignatureAlgorithm", ""))
        ev = ctx.evidence(
            "aws:acm.DescribeCertificate",
            f"{region}/{_arn_tail(arn)}",
            {
                "status": "ok",
                "DomainName": cert.get("DomainName"),
                "Type": cert.get("Type"),
                "Status": cert.get("Status"),
                "KeyAlgorithm": cert.get("KeyAlgorithm"),
                "SignatureAlgorithm": cert.get("SignatureAlgorithm"),
                "NotAfter": _iso(cert.get("NotAfter")),
                "InUse": bool(cert.get("InUseBy")) or cert.get("InUse"),
                "RenewalEligibility": cert.get("RenewalEligibility"),
            },
            f"aws acm describe-certificate --certificate-arn {arn} --region {region}"
            + _profile_flag(ctx),
        )
        managed = cert.get("Type") == "AMAZON_ISSUED"
        asset = Asset(
            id=ctx.aid(region, "acm", _arn_tail(arn)),
            type=AssetType.CERTIFICATE,
            name=f"CN={cert.get('DomainName', '?')}",
            owner=ctx.owner,
            evidence=[ev],
            properties=ctx.base_props(
                region,
                arn=arn,
                issuer=cert.get("Issuer", ""),
                not_after=_iso(cert.get("NotAfter")),
                verified=None,  # read from configuration, not checked against a trust store
                source="ACM",
                resource=f"{_arn_tail(arn)[:8]}… ({region})",
                managed_by="AWS (managed renewal)" if managed else f"you ({cert.get('Type')})",
                status=cert.get("Status"),
                in_use_by=[_arn_tail(a) for a in cert.get("InUseBy", [])][:10],
                used_by=[],
            ),
            crypto_uses=[
                CryptoUse(
                    algorithm=algo,
                    purpose=Purpose.CERTIFICATE,
                    protocol="X.509",
                    key_size=size,
                    parameters=params,
                    quantum_risk=QuantumRisk.MEDIUM,
                    evidence=[ev],
                ),
                CryptoUse(
                    algorithm=sig,
                    purpose=Purpose.SIGNATURE,
                    protocol="X.509",
                    quantum_risk=QuantumRisk.MEDIUM,
                    evidence=[ev],
                ),
            ],
        )
        out.append(asset)
    return out


def collect_iam_server_certificates(ctx: Context, region: str) -> list[Asset]:
    """Certificates uploaded to IAM (used by Classic ELB and CloudFront)."""
    from ..gcp.collectors import certificate_asset

    c = ctx.client
    out = []
    for meta in c.pages(
        "iam", GLOBAL_API_REGION, "list_server_certificates", "ServerCertificateMetadataList"
    ):
        name = meta["ServerCertificateName"]
        body = c.call(
            "iam", GLOBAL_API_REGION, "get_server_certificate", ServerCertificateName=name
        )
        pem = (body.get("ServerCertificate") or {}).get("CertificateBody", "")
        ev = ctx.evidence(
            "aws:iam.GetServerCertificate",
            f"iam server certificate {name}",
            {
                "status": "ok",
                "Expiration": _iso(meta.get("Expiration")),
                "UploadDate": _iso(meta.get("UploadDate")),
            },
            f"aws iam get-server-certificate --server-certificate-name {name} "
            "--query ServerCertificate.CertificateBody --output text | openssl x509 -noout -text"
            + _profile_flag(ctx),
        )
        asset = certificate_asset(
            ctx,  # only .owner is used
            ctx.aid(GLOBAL, "iam-server-cert", name),
            pem,
            ev,
            ctx.base_props(
                GLOBAL,
                arn=meta.get("Arn"),
                server_certificate_id=meta.get("ServerCertificateId"),
                source="IAM server certificate",
                resource=name,
                managed_by="you (uploaded)",
                used_by=[],
            ),
        )
        if asset:
            out.append(asset)
    return out


# --------------------------------------------------------------------------- KMS


def kms_algorithm(spec: str, usage: str) -> tuple[str, Purpose, int | None, QuantumRisk]:
    """(label, purpose, key size, quantum risk) for a KMS KeySpec and KeyUsage.

    The labels match those of the GCP collector, so the CBOM maps both the same way.
    """
    m = re.match(r"RSA_(\d+)", spec)
    if m:
        bits = int(m.group(1))
        if usage == "ENCRYPT_DECRYPT":
            return f"RSA-{bits} decryption", Purpose.KEY_EXCHANGE, bits, QuantumRisk.HIGH
        return f"RSA-{bits} signing", Purpose.SIGNATURE, bits, QuantumRisk.MEDIUM
    m = re.match(r"ECC_NIST_P(256|384|521)", spec)
    if m:
        size = int(m.group(1))
        if usage == "KEY_AGREEMENT":
            return f"ECDH P{size} key agreement", Purpose.KEY_EXCHANGE, size, QuantumRisk.HIGH
        return f"ECDSA P{size} signing", Purpose.SIGNATURE, size, QuantumRisk.MEDIUM
    if spec == "ECC_SECG_P256K1":
        return "ECDSA SECP256K1 signing", Purpose.SIGNATURE, 256, QuantumRisk.MEDIUM
    if "EDWARDS25519" in spec:
        return "Ed25519 signing", Purpose.SIGNATURE, 256, QuantumRisk.MEDIUM
    if spec == "SM2":
        if usage == "SIGN_VERIFY":
            return "SM2 signing", Purpose.SIGNATURE, 256, QuantumRisk.MEDIUM
        return "SM2 encryption", Purpose.KEY_EXCHANGE, 256, QuantumRisk.HIGH
    m = re.match(r"ML_DSA_(44|65|87)", spec)
    if m:
        return f"ML-DSA-{m.group(1)} signing", Purpose.SIGNATURE, None, QuantumRisk.NONE
    m = re.match(r"ML_KEM_(512|768|1024)", spec)
    if m:
        return f"ML-KEM-{m.group(1)}", Purpose.KEY_EXCHANGE, None, QuantumRisk.NONE
    if spec in ("SYMMETRIC_DEFAULT", "AES_256"):
        return "AES-256-GCM", Purpose.SYMMETRIC, 256, QuantumRisk.LOW
    m = re.match(r"HMAC_(224|256|384|512)", spec)
    if m:
        return f"HMAC-SHA{m.group(1)}", Purpose.HASH, None, QuantumRisk.LOW
    return spec or "unknown", Purpose.SYMMETRIC, None, QuantumRisk.LOW


# Key states that still hold usable (or re-enableable) key material.
KMS_LIVE_STATES = ("Enabled", "Disabled", "PendingImport", "Creating", "Updating", "Unavailable")


def collect_kms(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    aliases: dict[str, str] = {}
    for a in c.pages("kms", region, "list_aliases", "Aliases"):
        if a.get("TargetKeyId"):
            aliases.setdefault(a["TargetKeyId"], a["AliasName"])
    keys = list(c.pages("kms", region, "list_keys", "Keys"))

    def describe(k: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        meta = c.call("kms", region, "describe_key", KeyId=k["KeyId"])["KeyMetadata"]
        rot = None
        if (
            meta.get("KeyManager") == "CUSTOMER"
            and meta.get("KeySpec") == "SYMMETRIC_DEFAULT"
            and meta.get("KeyState") == "Enabled"
            and meta.get("Origin") == "AWS_KMS"
        ):
            try:
                rot = c.call("kms", region, "get_key_rotation_status", KeyId=k["KeyId"])
            except ApiError:
                rot = None
        return meta, rot

    with ThreadPoolExecutor(max_workers=6) as pool:
        described = list(pool.map(describe, keys))
    out = []
    for meta, rot in described:
        spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or ""
        usage = meta.get("KeyUsage", "")
        label, purpose, size, risk = kms_algorithm(spec, usage)
        alias = aliases.get(meta["KeyId"])
        aws_managed = meta.get("KeyManager") == "AWS"
        state = meta.get("KeyState")
        ev = ctx.evidence(
            "aws:kms.DescribeKey",
            f"{region}/{alias or meta['KeyId']}",
            {
                "status": "ok",
                "KeySpec": spec,
                "KeyUsage": usage,
                "KeyState": state,
                "KeyManager": meta.get("KeyManager"),
                "Origin": meta.get("Origin"),
                "MultiRegion": meta.get("MultiRegion"),
                "KeyRotationEnabled": (rot or {}).get("KeyRotationEnabled"),
                "RotationPeriodInDays": (rot or {}).get("RotationPeriodInDays"),
            },
            f"aws kms describe-key --key-id {meta['KeyId']} --region {region}" + _profile_flag(ctx),
        )
        live = 1 if state in KMS_LIVE_STATES else 0
        rotation_days = None
        if rot and rot.get("KeyRotationEnabled"):
            rotation_days = rot.get("RotationPeriodInDays") or 365
        out.append(
            Asset(
                id=ctx.aid(region, "kms", alias or meta["KeyId"]),
                type=AssetType.KEY,
                name=f"KMS key {alias or meta['KeyId']} ({region})",
                owner=Owner(OwnerKind.PROVIDER, "AWS", "AWS managed key: AWS rotates it")
                if aws_managed
                else ctx.owner,
                evidence=[ev],
                properties=ctx.base_props(
                    region,
                    kind="aws-kms",
                    key_id=meta["KeyId"],
                    alias=alias,
                    kms_purpose=usage,
                    kms_algorithm=spec,
                    key_manager=meta.get("KeyManager"),
                    origin=meta.get("Origin"),
                    key_state=state,
                    primary_state="ENABLED"
                    if state == "Enabled"
                    else ("DISABLED" if state == "Disabled" else state),
                    rotation_days=rotation_days,
                    rotation_checked=rot is not None,
                    live_versions=live,
                ),
                crypto_uses=[
                    CryptoUse(
                        algorithm=label,
                        purpose=purpose,
                        protocol="AWS KMS",
                        key_size=size,
                        parameters={"kms_algorithm": spec, "key_usage": usage},
                        quantum_risk=risk,
                        evidence=[ev],
                    )
                ],
            )
        )
    return out


# --------------------------------------------------------------------------- RDS


# rds-ca-2019 expired on 22 August 2024.
EXPIRED_RDS_CAS = {"rds-ca-2019", "rds-ca-2015"}
_CA_KEYS = {
    "rds-ca-rsa2048-g1": ("RSA", 2048),
    "rds-ca-rsa4096-g1": ("RSA", 4096),
    "rds-ca-ecc384-g1": ("ECDSA", 384),
    "rds-ca-2019": ("RSA", 2048),
}


def _tls_param(engine: str) -> str | None:
    e = engine.lower()
    if "postgres" in e or "sqlserver" in e:
        return "rds.force_ssl"
    if "mysql" in e or "mariadb" in e:
        return "require_secure_transport"
    return None  # Oracle / Db2: TLS is set in an option group


def _param_value(
    c: AwsClient, region: str, group: str, name: str, cluster: bool, cache: dict
) -> str | None:
    key = (group, cluster)
    if key not in cache:
        values: dict[str, str | None] = {}
        op = "describe_db_cluster_parameters" if cluster else "describe_db_parameters"
        arg = "DBClusterParameterGroupName" if cluster else "DBParameterGroupName"
        try:
            for p in c.pages("rds", region, op, "Parameters", **{arg: group}):
                if p.get("ParameterName") in ("rds.force_ssl", "require_secure_transport"):
                    values[p["ParameterName"]] = p.get("ParameterValue")
        except ApiError:
            values = {"_error": "could not read"}
        cache[key] = values
    return cache[key].get(name)


def collect_rds(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    cache: dict = {}
    out = []
    clusters = {
        cl["DBClusterIdentifier"]: cl
        for cl in c.pages("rds", region, "describe_db_clusters", "DBClusters")
    }
    for inst in c.pages("rds", region, "describe_db_instances", "DBInstances"):
        engine = inst.get("Engine", "")
        param = _tls_param(engine)
        cluster_id = inst.get("DBClusterIdentifier")
        value = None
        group = ""
        if param and cluster_id and cluster_id in clusters:
            group = clusters[cluster_id].get("DBClusterParameterGroup", "")
            value = _param_value(c, region, group, param, True, cache)
        elif param:
            groups = inst.get("DBParameterGroups") or [{}]
            group = groups[0].get("DBParameterGroupName", "")
            value = _param_value(c, region, group, param, False, cache) if group else None
        enforced = None if value is None else value.strip().lower() in ("1", "on", "true")
        ca = inst.get("CACertificateIdentifier", "")
        ca_alg, ca_size = _CA_KEYS.get(ca, ("RSA", None))
        name = inst["DBInstanceIdentifier"]
        ev = ctx.evidence(
            "aws:rds.DescribeDBInstances",
            f"{region}/{name}",
            {
                "status": "ok",
                "Engine": engine,
                "EngineVersion": inst.get("EngineVersion"),
                "PubliclyAccessible": inst.get("PubliclyAccessible"),
                "CACertificateIdentifier": ca,
                "DBClusterIdentifier": cluster_id,
                "parameter_group": group,
                "tls_parameter": param,
                "tls_parameter_value": value,
            },
            f"aws rds describe-db-instances --db-instance-identifier {name} --region {region}"
            + _profile_flag(ctx),
        )
        out.append(
            Asset(
                id=ctx.aid(region, "rds", name),
                type=AssetType.DATABASE,
                name=f"RDS {name} ({engine}, {region})",
                owner=ctx.owner,
                evidence=[ev],
                properties=ctx.base_props(
                    region,
                    engine=engine,
                    public_ip=bool(inst.get("PubliclyAccessible")),
                    ca_identifier=ca,
                    ca_expired=ca in EXPIRED_RDS_CAS,
                    tls_parameter=param,
                    tls_parameter_value=value,
                    tls_enforced=enforced,
                    parameter_group=group,
                    cluster=cluster_id,
                ),
                crypto_uses=[
                    CryptoUse(
                        algorithm=ca_alg,
                        purpose=Purpose.CERTIFICATE,
                        protocol="X.509 (RDS server CA)",
                        key_size=ca_size,
                        parameters={"ca": ca},
                        quantum_risk=QuantumRisk.MEDIUM,
                        evidence=[ev],
                    )
                ],
            )
        )
    return out


# --------------------------------------------------------------------------- S3

_S3_CAP = 500  # buckets per scan; more are counted, not read
_S3_SSE = {
    "AES256": "SSE-S3 (AES-256)",
    "aws:kms": "SSE-KMS (AES-256)",
    "aws:kms:dsse": "DSSE-KMS (AES-256, two layers)",
}


def s3_policy_tls(policy: Any) -> tuple[bool, str | None]:
    """(TLS required, minimum TLS version required) from a bucket policy document.

    TLS is required by a Deny statement with ``aws:SecureTransport`` = false; a
    minimum version by a Deny with ``NumericLessThan`` on ``s3:TlsVersion``.
    """
    import json

    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError:
            return False, None
    stmts = (policy or {}).get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    tls, min_tls = False, None
    for st in stmts:
        if str(st.get("Effect", "")).lower() != "deny":
            continue
        for op, cond in (st.get("Condition") or {}).items():
            for key, value in (cond or {}).items():
                values = value if isinstance(value, list) else [value]
                k = key.lower()
                if (
                    op.lower() == "bool"
                    and k == "aws:securetransport"
                    and any(str(v).lower() == "false" for v in values)
                ):
                    tls = True
                if op.lower().startswith("numericlessthan") and k == "s3:tlsversion":
                    try:
                        found = max(float(v) for v in values)
                    except ValueError:
                        continue
                    if min_tls is None or found > float(min_tls):
                        min_tls = str(found)
    return tls, min_tls


def _bucket_region(c: AwsClient, name: str) -> str:
    loc = c.call("s3", GLOBAL_API_REGION, "get_bucket_location", Bucket=name)
    region = loc.get("LocationConstraint") or "us-east-1"
    return "eu-west-1" if region == "EU" else region


def collect_s3(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    buckets = c.call("s3", GLOBAL_API_REGION, "list_buckets").get("Buckets") or []
    out = []
    for b in buckets[:_S3_CAP]:
        name = b["Name"]
        try:
            where = _bucket_region(c, name)
        except ApiError:
            where = "unknown"
        if ctx.regions and where not in ctx.regions and where != "unknown":
            continue
        api_region = where if where != "unknown" else GLOBAL_API_REGION
        result: dict[str, Any] = {"status": "ok", "region": where}
        try:
            doc = c.call("s3", api_region, "get_bucket_policy", Bucket=name).get("Policy")
            tls, min_tls = s3_policy_tls(doc)
            result["policy"] = "present"
        except ApiError as exc:
            if exc.code == "NoSuchBucketPolicy":
                tls, min_tls = False, None
                result["policy"] = "none"
            else:
                tls, min_tls = None, None
                result["policy"] = f"not readable ({exc.kind})"
        result.update(tls_required=tls, min_tls_required=min_tls)
        try:
            enc = c.call("s3", api_region, "get_bucket_encryption", Bucket=name)
            rules = (enc.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or [{}]
            alg = (rules[0].get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm", "")
            sse = _S3_SSE.get(alg, alg or "SSE-S3 (AES-256)")
        except ApiError:
            sse = "SSE-S3 (AES-256)"  # the default for every bucket since January 2023
        result["encryption"] = sse
        ev = ctx.evidence(
            "aws:s3.GetBucketPolicy",
            f"s3://{name}",
            result,
            f"aws s3api get-bucket-policy --bucket {name}" + _profile_flag(ctx),
        )
        out.append(
            Asset(
                id=ctx.aid(where, "s3", name),
                type=AssetType.STORAGE,
                name=f"S3 bucket {name} ({where})",
                owner=ctx.owner,
                evidence=[ev],
                properties=ctx.base_props(
                    where,
                    service="s3",
                    bucket=name,
                    tls_required=tls,
                    min_tls_required=min_tls,
                    encryption=sse,
                ),
                crypto_uses=[
                    CryptoUse(
                        algorithm="AES-256",
                        purpose=Purpose.SYMMETRIC,
                        protocol=f"S3 at rest: {sse}",
                        key_size=256,
                        quantum_risk=QuantumRisk.LOW,
                        evidence=[ev],
                    )
                ],
            )
        )
    if len(buckets) > _S3_CAP:
        ctx.notes.append(f"S3: {len(buckets)} buckets, only the first {_S3_CAP} were read.")
    return out


# --------------------------------------------------------------------------- DynamoDB

_DDB_CAP = 200  # tables per region


def collect_dynamodb(ctx: Context, region: str) -> list[Asset]:
    c = ctx.client
    out = []
    names = list(c.pages("dynamodb", region, "list_tables", "TableNames"))
    for name in names[:_DDB_CAP]:
        table = c.call("dynamodb", region, "describe_table", TableName=name).get("Table") or {}
        sse = table.get("SSEDescription") or {}
        if sse.get("SSEType") == "KMS":
            key = (sse.get("KMSMasterKeyArn") or "").rsplit("/", 1)[-1]
            enc = f"KMS key {key}" if key else "AWS managed KMS key"
        else:
            enc = "AWS owned key"
        ev = ctx.evidence(
            "aws:dynamodb.DescribeTable",
            f"{region}/{name}",
            {"status": "ok", "encryption": enc, "TableStatus": table.get("TableStatus")},
            f"aws dynamodb describe-table --table-name {name} --region {region}"
            + _profile_flag(ctx),
        )
        out.append(
            Asset(
                id=ctx.aid(region, "dynamodb", name),
                type=AssetType.STORAGE,
                name=f"DynamoDB table {name} ({region})",
                owner=ctx.owner,
                evidence=[ev],
                properties=ctx.base_props(region, service="dynamodb", table=name, encryption=enc),
                crypto_uses=[
                    CryptoUse(
                        algorithm="AES-256",
                        purpose=Purpose.SYMMETRIC,
                        protocol=f"DynamoDB at rest: {enc}",
                        key_size=256,
                        quantum_risk=QuantumRisk.LOW,
                        evidence=[ev],
                    )
                ],
            )
        )
    if len(names) > _DDB_CAP:
        ctx.notes.append(f"DynamoDB {region}: {len(names)} tables, first {_DDB_CAP} read.")
    return out


# --------------------------------------------------------------------------- EC2 key pairs


def collect_ec2_key_pairs(ctx: Context, region: str) -> list[Asset]:
    out = []
    for kp in ctx.client.pages("ec2", region, "describe_key_pairs", "KeyPairs"):
        kind = (kp.get("KeyType") or "rsa").lower()
        ev = ctx.evidence(
            "aws:ec2.DescribeKeyPairs",
            f"{region}/{kp['KeyName']}",
            {"status": "ok", "KeyType": kind, "CreateTime": _iso(kp.get("CreateTime"))},
            f"aws ec2 describe-key-pairs --key-names {kp['KeyName']} --region {region}"
            + _profile_flag(ctx),
        )
        out.append(
            Asset(
                id=ctx.aid(region, "ec2-key-pair", kp["KeyName"]),
                type=AssetType.KEY,
                name=f"EC2 key pair {kp['KeyName']} ({region})",
                owner=ctx.owner,
                evidence=[ev],
                properties=ctx.base_props(
                    region,
                    kind="ec2-key-pair",
                    key_type=kind,
                    age_days=_age_days(kp.get("CreateTime")),
                ),
                crypto_uses=[
                    CryptoUse(
                        algorithm="RSA" if kind == "rsa" else "Ed25519",
                        purpose=Purpose.SIGNATURE,
                        protocol="SSH",
                        key_size=None if kind != "ed25519" else 256,
                        parameters={"key_algorithm": f"ssh-{kind}"},
                        quantum_risk=QuantumRisk.MEDIUM,
                        evidence=[ev],
                    )
                ],
            )
        )
    return out


# --------------------------------------------------------------------------- runner

Collector = Callable[[Context, str], list[Asset]]

# Not failures: a region that is not enabled, or one the organization's SCPs deny
# (nothing can be created there either).
_SKIP_KINDS = ("region-disabled", "blocked-by-scp")

# name -> (function, regional?)
COLLECTORS: dict[str, tuple[Collector, bool]] = {
    "load-balancers": (collect_elbv2, True),
    "classic-load-balancers": (collect_classic_elb, True),
    "cloudfront": (collect_cloudfront, False),
    "api-gateway": (collect_api_gateway, True),
    "acm": (collect_acm, True),
    "iam-server-certificates": (collect_iam_server_certificates, False),
    "kms": (collect_kms, True),
    "rds": (collect_rds, True),
    "ec2-key-pairs": (collect_ec2_key_pairs, True),
    "s3": (collect_s3, False),
    "dynamodb": (collect_dynamodb, True),
}


def run_collectors(ctx: Context, only: list[str] | None = None) -> list[Asset]:
    jobs = [
        (name, fn, region)
        for name, (fn, regional) in COLLECTORS.items()
        if not only or name in only
        for region in (ctx.regions if regional else [GLOBAL])
    ]

    def run(job: tuple[str, Collector, str]) -> tuple[str, str, list[Asset] | ApiError]:
        name, fn, region = job
        try:
            return name, region, fn(ctx, region)
        except ApiError as exc:
            return name, region, exc

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run, jobs))

    assets: list[Asset] = []
    for name in dict.fromkeys(j[0] for j in jobs):
        mine = [(region, r) for n, region, r in results if n == name]
        failed = {
            region: f"{r.kind}: {r.code} {r.message}".strip()
            for region, r in mine
            if isinstance(r, ApiError) and r.kind not in _SKIP_KINDS
        }
        skipped = [
            region for region, r in mine if isinstance(r, ApiError) and r.kind in _SKIP_KINDS
        ]
        found = [a for _, r in mine if not isinstance(r, ApiError) for a in r]
        assets += found
        ok_regions = len(mine) - len(failed) - len(skipped)
        skip_kinds = {r.kind for _, r in mine if isinstance(r, ApiError) and r.kind in _SKIP_KINDS}
        if not failed:
            status = "ok" if ok_regions or not skipped else sorted(skip_kinds)[0]
        elif ok_regions:
            status = "partial"
        else:
            kinds = {
                r.kind for _, r in mine if isinstance(r, ApiError) and r.kind not in _SKIP_KINDS
            }
            status = kinds.pop() if len(kinds) == 1 else "error"
        st: dict[str, Any] = {
            "status": status,
            "resources": sum(1 for a in found if a.type != AssetType.TLS_POLICY),
            "regions": len(mine),
        }
        if failed:
            st["failed_regions"] = failed
            first = next(iter(failed.items()))
            st["message"] = f"{len(failed)} region(s) failed, e.g. {first[0]}: {first[1]}"
        if skipped:
            st["skipped_regions"] = skipped
            why = (
                "denied by an organization SCP"
                if "blocked-by-scp" in skip_kinds
                else "not enabled for the account"
            )
            st["note"] = f"{len(skipped)} region(s) skipped, {why}: {', '.join(skipped)}"
        ctx.status[name] = st
    return assets


def link_certificates(assets: list[Asset]) -> None:
    """Point frontends at the certificate assets they serve, and back."""
    index: dict[str, Asset] = {}
    for a in assets:
        if a.type == AssetType.CERTIFICATE:
            for key in ("arn", "server_certificate_id"):
                if a.properties.get(key):
                    index[a.properties[key]] = a
    for fe in assets:
        if fe.type != AssetType.LB_FRONTEND:
            continue
        for ref in fe.properties.get("certificate_refs", []):
            cert = index.get(ref)
            if cert and cert.id not in fe.properties["certificates"]:
                fe.properties["certificates"].append(cert.id)
                cert.properties.setdefault("used_by", []).append(fe.name)
