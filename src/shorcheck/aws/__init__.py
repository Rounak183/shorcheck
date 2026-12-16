"""AWS collectors (M4): read the configuration behind the endpoints.

    from shorcheck.aws import scan_aws
    result = scan_aws(profile="sandbox", regions=["eu-west-1"])

Read-only: only ``Describe*``, ``List*`` and ``Get*`` calls (enforced by the
client). See ``deploy/aws/shorcheck-reader-policy.json`` for the minimum IAM policy;
the AWS managed ``SecurityAudit`` policy also covers it.
"""

from __future__ import annotations

import platform

from .. import __version__
from ..model import Asset, AssetType, Evidence, Owner, OwnerKind, ScanResult, Severity, utc_now
from ..rules import evaluate
from .client import ApiError, AwsClient, CredentialsError
from .collectors import COLLECTORS, PERMISSIONS, Context, link_certificates, run_collectors
from .rules import evaluate_aws

__all__ = ["COLLECTORS", "PERMISSIONS", "ApiError", "AwsClient", "CredentialsError", "scan_aws"]

LIMITATIONS = [
    "Reads configuration, not traffic. Whether post-quantum key exchange is negotiated "
    "is inferred from the security policy name (ELB and API Gateway '...PQ...' policies) "
    "and from AWS's statement that CloudFront offers it under every policy. Probe the "
    "frontends with 'shorcheck scan HOST:443' to confirm (the report lists the commands).",
    "Covers ALB/NLB and Classic Load Balancer listeners and their security policies, "
    "CloudFront distributions (viewer and origin TLS), API Gateway custom domains, ACM and "
    "IAM server certificates, KMS keys, RDS/Aurora TLS settings and server CA, S3 bucket "
    "policies (TLS required, minimum TLS) and encryption, DynamoDB tables, and EC2 key "
    "pairs. Not yet: default execute-api endpoints, AppSync, IoT, Transfer Family, "
    "OpenSearch, ElastiCache/MSK in-transit TLS, Site-to-Site VPN (IKE), EBS encryption, "
    "Secrets Manager contents (never read).",
    "S3 and DynamoDB endpoints are run by AWS: shorcheck tests their TLS (one hello per "
    "regional endpoint in use) to show whether AWS offers hybrid post-quantum key "
    "exchange there. Whether your traffic uses it also depends on your clients: OpenSSL "
    "3.5+ (Python, Node) and Go 1.24+ offer it by default. S3 bucket policies are read "
    "for a Deny on aws:SecureTransport / s3:TlsVersion; other ways of refusing HTTP (an "
    "SCP, an access point policy) are not seen.",
    "CloudFront and API Gateway publish their policies' cipher lists only in the "
    "documentation, so RSA key exchange and 3DES are checked from the actual cipher list "
    "on load balancers only; for the others the minimum TLS version is checked.",
    "RDS: TLS enforcement is read from rds.force_ssl (PostgreSQL, SQL Server) or "
    "require_secure_transport (MySQL, MariaDB); Oracle and Db2 set TLS in option groups, "
    "which are not read. A parameter left at the engine default without a value is "
    "reported as unknown, not as a finding.",
    "Certificates are read for public metadata only and are not checked against a trust store.",
    "A collector that is not permitted in a region is reported under Coverage and skipped; "
    "the rest of the scan continues. Regions that are not enabled for the account are "
    "skipped.",
]


def default_owner(account: str, team: str | None) -> Owner:
    if team:
        return Owner(OwnerKind.TEAM, team)
    return Owner(
        OwnerKind.UNKNOWN,
        f"owner of AWS account {account}",
        "not attributed: pass --owner",
    )


def enabled_regions(client: AwsClient) -> list[str]:
    out = client.call("ec2", client.default_region(), "describe_regions", AllRegions=False)
    return sorted(
        r["RegionName"]
        for r in out.get("Regions", [])
        if r.get("OptInStatus") in (None, "opt-in-not-required", "opted-in")
    )


_SERVICE_ENDPOINTS = {
    "s3": "s3.{region}.amazonaws.com",
    "dynamodb": "dynamodb.{region}.amazonaws.com",
}
_ENDPOINT_CAP = 12


def probe_service_endpoints(ctx: Context, assets: list[Asset]) -> tuple[list[Asset], list]:
    """Test the TLS of the AWS endpoints the account's data is reached through.

    AWS runs the server side of these connections, so whether they offer hybrid
    post-quantum key exchange is AWS's setting; what you choose is the clients. One
    TLS hello per endpoint, the same probe as ``shorcheck scan``.
    """
    from ..scanner import scan

    wanted: list[str] = []
    for a in assets:
        service = a.properties.get("service")
        region = a.properties.get("region")
        if a.type == AssetType.STORAGE and service in _SERVICE_ENDPOINTS and region:
            host = _SERVICE_ENDPOINTS[service].format(region=region)
            if host not in wanted:
                wanted.append(host)
    if not wanted:
        ctx.status["service-endpoints"] = {"status": "ok", "resources": 0, "regions": 0}
        return [], []
    result = scan([(h, 443) for h in wanted[:_ENDPOINT_CAP]], [], dns=False)
    aws = Owner(
        OwnerKind.PROVIDER,
        "AWS",
        "AWS runs this endpoint; you choose the clients that connect to it",
    )
    for a in result.assets:
        a.owner = aws
        a.properties.setdefault("operator", "AWS")
    for f in result.findings:
        f.owner = aws
        f.properties["aws_service_endpoint"] = True
        if f.severity.rank < Severity.LOW.rank:
            f.properties["severity_before"] = f.severity.value
            f.severity = Severity.LOW  # nothing in the account can change it
        f.description += (
            " AWS runs this endpoint, so this is AWS's setting, not your account's. What "
            "you control is the client: TLS 1.3, and OpenSSL 3.5+ or Go 1.24+ to get the "
            "hybrid post-quantum key exchange where the endpoint offers it."
        )
    ctx.status["service-endpoints"] = {
        "status": "ok",
        "resources": len(wanted[:_ENDPOINT_CAP]),
        "regions": len({h.split(".")[1] for h in wanted}),
        "note": "TLS of " + ", ".join(wanted[:_ENDPOINT_CAP]),
    }
    return result.assets, result.findings


def scan_aws(
    *,
    profile: str | None = None,
    regions: list[str] | None = None,
    owner: str | None = None,
    client: AwsClient | None = None,
    only: list[str] | None = None,
    probe_endpoints: bool = True,
) -> ScanResult:
    """Inventory the crypto configuration of one AWS account (the credentials' account)."""
    started = utc_now()
    errors: dict[str, str] = {}
    assets: list[Asset] = []
    endpoint_assets: list[Asset] = []
    account = "unknown"
    try:
        client = client or AwsClient(profile=profile)
        ident = client.whoami()
        account = ident["account"]
        selected = regions or enabled_regions(client)
    except (CredentialsError, ApiError) as exc:
        errors[profile or "default"] = str(exc)
        selected = regions or []
        ident = {}
    if not errors:
        ctx = Context(
            client=client,
            account=account,
            owner=default_owner(account, owner),
            regions=selected,
        )
        assets = run_collectors(ctx, only)
        link_certificates(assets)
        endpoint_findings: list = []
        endpoint_assets: list[Asset] = []
        if probe_endpoints:
            endpoint_assets, endpoint_findings = probe_service_endpoints(ctx, assets)
            assets += endpoint_assets
        acct = Asset(
            id=f"aws:{account}",
            type=AssetType.CLOUD_PROJECT,
            name=f"AWS account {account}",
            owner=ctx.owner,
            properties={
                "provider": "aws",
                "account": account,
                "project": account,
                "regions": selected,
                "collectors": ctx.status,
            },
            evidence=[
                Evidence(
                    method=f"aws-collector:{name}",
                    target=f"aws://{account}",
                    timestamp=ctx.ts,
                    result=st,
                    ok=st.get("status") == "ok",
                    error="" if st.get("status") == "ok" else st.get("status", ""),
                )
                for name, st in ctx.status.items()
            ],
        )
        assets.insert(0, acct)
    probed = {id(a) for a in endpoint_assets} if not errors else set()
    findings = evaluate([a for a in assets if id(a) not in probed]) + evaluate_aws(assets)
    if not errors:
        findings += endpoint_findings
    findings.sort(key=lambda f: (f.severity.rank, f.asset_id, f.rule_id))
    caller = ident.get("arn", "")
    return ScanResult(
        tool="shorcheck",
        version=__version__,
        started_at=started,
        finished_at=utc_now(),
        targets=[f"aws://{account}"],
        environment={
            "scan_type": "aws",
            "python": platform.python_version(),
            "credentials": client.credential_source if client else "none",
            # The ARN type only (user / assumed-role), never the full ARN.
            "caller_type": caller.split(":")[5].split("/")[0] if caller.count(":") >= 5 else "",
            "regions": selected,
            "api_calls": client.calls if client else 0,
            "limitations": LIMITATIONS,
            **({"notes": ctx.notes} if not errors and ctx.notes else {}),
            **({"errors": errors} if errors else {}),
        },
        assets=assets,
        findings=findings,
    )
