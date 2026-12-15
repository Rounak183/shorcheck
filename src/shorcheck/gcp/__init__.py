"""Google Cloud collectors (M2): read the configuration behind the endpoints.

    from shorcheck.gcp import scan_gcp
    result = scan_gcp(["my-project"])

Read-only: only ``GET`` calls, with the read-only cloud-platform scope where the
credentials allow it. See ``deploy/gcp/shorcheck-reader-role.yaml`` for the
minimum custom role.
"""

from __future__ import annotations

import platform

from .. import __version__
from ..model import Asset, AssetType, Evidence, Owner, OwnerKind, ScanResult, utc_now
from ..rules import evaluate
from .client import ApiError, CredentialsError, GcpClient
from .collectors import COLLECTORS, PERMISSIONS, Context, run_collectors
from .rules import evaluate_gcp

__all__ = ["COLLECTORS", "PERMISSIONS", "ApiError", "CredentialsError", "GcpClient", "scan_gcp"]

LIMITATIONS = [
    "Reads configuration, not traffic: whether a load balancer negotiates post-quantum "
    "key exchange (X25519MLKEM768) is decided by Google's front ends and is not visible "
    "in the SSL policy. In our test (December 2026) a global external Application Load "
    "Balancer accepted X25519MLKEM768 even with a COMPATIBLE / TLS 1.0 policy; the policy "
    "decides what older clients can fall back to. Probe the frontends with 'shorcheck "
    "scan IP:PORT' (the report lists the commands).",
    "Covers load balancer SSL policies, target HTTPS/SSL proxies and their certificates, "
    "Certificate Manager, Cloud SQL, Cloud KMS and user-managed service-account keys. Not "
    "yet: GKE ingress/Gateway TLS, Cloud Run/App Engine custom domains, Cloud Storage "
    "CMEK, VPN/Interconnect (IKE), Secret Manager contents (never read).",
    "Certificates are parsed for public metadata only and are not checked against a trust store.",
    "A collector whose API is not enabled or not permitted is reported under Coverage and "
    "skipped; the rest of the scan continues.",
]


def default_owner(project: str, team: str | None) -> Owner:
    if team:
        return Owner(OwnerKind.TEAM, team)
    return Owner(
        OwnerKind.UNKNOWN,
        f"owner of GCP project {project}",
        "not attributed: pass --owner",
    )


def scan_gcp(
    projects: list[str],
    *,
    owner: str | None = None,
    client: GcpClient | None = None,
    only: list[str] | None = None,
) -> ScanResult:
    """Inventory the crypto configuration of one or more Google Cloud projects."""
    started = utc_now()
    client = client or GcpClient()
    assets: list[Asset] = []
    errors: dict[str, str] = {}
    for project in projects:
        ctx = Context(client=client, project=project, owner=default_owner(project, owner))
        try:
            run_collectors(ctx, only)
        except CredentialsError as exc:
            errors[project] = str(exc)
            break
        proj = Asset(
            id=f"gcp:{project}",
            type=AssetType.CLOUD_PROJECT,
            name=f"GCP project {project}",
            owner=ctx.owner,
            properties={"provider": "gcp", "project": project, "collectors": ctx.status},
            evidence=[
                Evidence(
                    method=f"gcp-collector:{name}",
                    target=f"projects/{project}",
                    timestamp=ctx.ts,
                    result=st,
                    ok=st.get("status") == "ok",
                    error="" if st.get("status") == "ok" else st.get("status", ""),
                )
                for name, st in ctx.status.items()
            ],
        )
        assets.append(proj)
        assets += ctx.assets
    findings = evaluate(assets) + evaluate_gcp(assets)
    findings.sort(key=lambda f: (f.severity.rank, f.asset_id, f.rule_id))
    return ScanResult(
        tool="shorcheck",
        version=__version__,
        started_at=started,
        finished_at=utc_now(),
        targets=[f"gcp://{p}" for p in projects],
        environment={
            "scan_type": "gcp",
            "python": platform.python_version(),
            "credentials": client.token_source,
            "api_calls": client.calls,
            "limitations": LIMITATIONS,
            **({"errors": errors} if errors else {}),
        },
        assets=assets,
        findings=findings,
    )
