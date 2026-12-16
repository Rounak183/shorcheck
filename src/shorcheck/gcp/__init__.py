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
from ..model import Asset, AssetType, Evidence, Owner, OwnerKind, ScanResult, Severity, utc_now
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
    "Certificate Manager, Cloud SQL and AlloyDB TLS settings, Memorystore for Redis "
    "in-transit encryption, Cloud Storage, Firestore/Datastore, Spanner and Bigtable "
    "(encryption at rest, Google-managed or customer-managed key), Cloud KMS and "
    "user-managed service-account keys. Not yet: GKE ingress/Gateway TLS, Cloud Run/App "
    "Engine custom domains, Pub/Sub, BigQuery, VPN/Interconnect (IKE), Secret Manager "
    "contents (never read).",
    "Cloud Storage, Firestore, Spanner and Bigtable are reached through Google's own "
    "endpoints (*.googleapis.com), whose TLS is Google's setting: there is no per-bucket "
    "or per-database switch to allow plain HTTP. shorcheck tests the TLS of the endpoints "
    "of the services in use (one hello each) to show whether Google offers hybrid "
    "post-quantum key exchange there. Whether your traffic uses it also depends on your "
    "clients: OpenSSL 3.5+ (Python, Node) and Go 1.24+ offer it by default; gRPC clients "
    "use their own TLS stack.",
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


_SERVICE_ENDPOINTS = {
    "cloud-storage": "storage.googleapis.com",
    "firestore": "firestore.googleapis.com",
    "datastore": "datastore.googleapis.com",
    "spanner": "spanner.googleapis.com",
    "bigtable": "bigtable.googleapis.com",
}


def probe_service_endpoints(assets: list[Asset]) -> tuple[list[Asset], list, dict]:
    """Test the TLS of the Google endpoints the projects' data is reached through.

    Google runs the server side, so whether they offer hybrid post-quantum key
    exchange is Google's setting; what you choose is the clients. One TLS hello per
    endpoint, the same probe as ``shorcheck scan``.
    """
    from ..scanner import scan

    wanted: list[str] = []
    for a in assets:
        host = _SERVICE_ENDPOINTS.get(a.properties.get("service", ""))
        if a.type == AssetType.STORAGE and host and host not in wanted:
            wanted.append(host)
    if not wanted:
        return [], [], {"status": "ok", "resources": 0}
    result = scan([(h, 443) for h in wanted], [], dns=False)
    google = Owner(
        OwnerKind.PROVIDER,
        "Google",
        "Google runs this endpoint; you choose the clients that connect to it",
    )
    for a in result.assets:
        a.owner = google
        a.properties.setdefault("operator", "Google")
    for f in result.findings:
        f.owner = google
        f.properties["gcp_service_endpoint"] = True
        if f.severity.rank < Severity.LOW.rank:
            f.properties["severity_before"] = f.severity.value
            f.severity = Severity.LOW  # nothing in the project can change it
        f.description += (
            " Google runs this endpoint, so this is Google's setting, not your project's. "
            "What you control is the client: TLS 1.3, and OpenSSL 3.5+ or Go 1.24+ to get "
            "the hybrid post-quantum key exchange where the endpoint offers it."
        )
    return (
        result.assets,
        result.findings,
        {"status": "ok", "resources": len(wanted), "note": "TLS of " + ", ".join(wanted)},
    )


def scan_gcp(
    projects: list[str],
    *,
    owner: str | None = None,
    client: GcpClient | None = None,
    only: list[str] | None = None,
    probe_endpoints: bool = True,
) -> ScanResult:
    """Inventory the crypto configuration of one or more Google Cloud projects."""
    started = utc_now()
    client = client or GcpClient()
    assets: list[Asset] = []
    errors: dict[str, str] = {}
    notes: list[str] = []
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
        notes += [f"{project}: {n}" for n in ctx.notes]
    findings = evaluate(assets) + evaluate_gcp(assets)
    if probe_endpoints and not errors:
        ep_assets, ep_findings, status = probe_service_endpoints(assets)
        projects_seen = [a for a in assets if a.type == AssetType.CLOUD_PROJECT]
        if projects_seen:
            projects_seen[0].properties["collectors"]["service-endpoints"] = status
            projects_seen[0].evidence.append(
                Evidence(
                    method="gcp-collector:service-endpoints",
                    target="*.googleapis.com",
                    timestamp=utc_now(),
                    result=status,
                    ok=True,
                )
            )
        assets += ep_assets
        findings += ep_findings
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
            **({"notes": notes} if notes else {}),
            **({"errors": errors} if errors else {}),
        },
        assets=assets,
        findings=findings,
    )
