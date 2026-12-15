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
from ..model import Asset, AssetType, Evidence, Owner, OwnerKind, ScanResult, utc_now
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
    "IAM server certificates, KMS keys, RDS/Aurora TLS settings and server CA, and EC2 key "
    "pairs. Not yet: default execute-api endpoints, AppSync, IoT, Transfer Family, "
    "OpenSearch, ElastiCache/MSK in-transit TLS, Site-to-Site VPN (IKE), S3 and EBS "
    "encryption settings, Secrets Manager contents (never read).",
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


def scan_aws(
    *,
    profile: str | None = None,
    regions: list[str] | None = None,
    owner: str | None = None,
    client: AwsClient | None = None,
    only: list[str] | None = None,
) -> ScanResult:
    """Inventory the crypto configuration of one AWS account (the credentials' account)."""
    started = utc_now()
    errors: dict[str, str] = {}
    assets: list[Asset] = []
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
    findings = evaluate(assets) + evaluate_aws(assets)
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
            **({"errors": errors} if errors else {}),
        },
        assets=assets,
        findings=findings,
    )
