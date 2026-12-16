"""Stable Python API for using shorcheck from other tools.

Everything here is a public, documented interface: other projects (CI jobs,
agent pipelines) should import from ``shorcheck.api`` rather than from the
internal modules, which may change between releases.

    from shorcheck.api import scan_code, scan_endpoints, render_markdown

    result = scan_code(["."])                 # a local folder or a public git URL
    print(summarize(result))                  # counts by severity and quantum risk
    open("crypto.md", "w").write(render_markdown(result))
    open("crypto.json", "w").write(result.to_json())
    open("crypto.sarif", "w").write(render_sarif(result))   # code scans only
    open("crypto.cdx.json", "w").write(render_cbom(result))  # CycloneDX 1.6 CBOM
    open("crypto.html", "w").write(render_html(result))      # one page with charts

    compare(result, load_baseline("baseline.json"))  # diff mode: marks new findings
    new = [f for f in result.findings if is_changed(f)]

All scans are read-only: code scans never execute or install the scanned code,
endpoint scans only send a hello and read the answer.
"""

from __future__ import annotations

from collections import Counter

from .baseline import BaselineError, compare, is_changed, load_baseline
from .cbom import build_cbom, render_cbom
from .codescan import scan_code as _scan_code
from .htmlreport import render_html
from .model import Asset, Finding, QuantumRisk, ScanResult, Severity
from .report import render_code_markdown
from .report import render_markdown as _render_endpoint_markdown
from .sarif import render_sarif
from .scanner import parse_target
from .scanner import scan as _scan

__all__ = [
    "Asset",
    "BaselineError",
    "Finding",
    "QuantumRisk",
    "ScanResult",
    "Severity",
    "build_cbom",
    "compare",
    "is_changed",
    "load_baseline",
    "render_cbom",
    "render_html",
    "render_markdown",
    "render_sarif",
    "scan_aws",
    "scan_code",
    "scan_endpoints",
    "scan_gcp",
    "summarize",
]


def scan_code(
    sources: list[str], *, owner: str | None = None, include_tests: bool = False
) -> ScanResult:
    """Scan local folders or public https git URLs for cryptography in code and config.

    ``include_tests`` only changes the report's summary counts; test-code findings
    are always returned, marked with ``finding.properties["test_code"] = True``.
    Repositories that fail (for example a clone error) are listed in
    ``result.environment["errors"]`` instead of raising.
    """
    return _scan_code(list(sources), owner=owner, include_tests=include_tests)


def scan_endpoints(
    targets: list[str],
    *,
    ssh: list[str] | None = None,
    dns: bool = True,
    owner: str | None = None,
    timeout: float = 5.0,
) -> ScanResult:
    """Probe live endpoints: TLS (``host`` or ``host:port``), optional SSH, and DNSSEC.

    Only probe systems you are authorised to test.
    """
    tls = [parse_target(t, 443) for t in targets]
    ssh_targets = [parse_target(t, 22) for t in (ssh or [])]
    return _scan(tls, ssh_targets, dns=dns, owner=owner, timeout=timeout)


def scan_gcp(
    projects: list[str], *, owner: str | None = None, only: list[str] | None = None
) -> ScanResult:
    """Read the crypto configuration of Google Cloud projects (read-only API calls).

    Uses Application Default Credentials (``pip install shorcheck[gcp]``) or the
    gcloud CLI. ``only`` limits the collectors, e.g. ``["cloud-kms"]``. A collector
    whose API is disabled or not permitted is reported in the project asset's
    ``properties["collectors"]`` instead of raising.
    """
    from .gcp import scan_gcp as _scan_gcp

    return _scan_gcp(list(projects), owner=owner, only=only)


def scan_aws(
    *,
    profile: str | None = None,
    regions: list[str] | None = None,
    owner: str | None = None,
    only: list[str] | None = None,
) -> ScanResult:
    """Read the crypto configuration of one AWS account (read-only API calls).

    Uses the normal AWS credential chain or ``profile`` (``pip install shorcheck[aws]``).
    ``regions`` defaults to every region enabled for the account; ``only`` limits the
    collectors, e.g. ``["kms"]``. A collector that is not permitted is reported in the
    account asset's ``properties["collectors"]`` instead of raising.
    """
    from .aws import scan_aws as _scan_aws

    return _scan_aws(profile=profile, regions=regions, owner=owner, only=only)


def render_markdown(result: ScanResult) -> str:
    """Render a scan result as the Markdown report (code or endpoint layout)."""
    if result.environment.get("scan_type") == "code":
        return render_code_markdown(result)
    return _render_endpoint_markdown(result)  # also handles cloud and project scans


def summarize(result: ScanResult, *, include_tests: bool = False) -> dict:
    """Counts a pipeline can act on: findings by severity, by quantum risk and by rule.

    Test-code findings are left out unless ``include_tests`` is set.
    """
    counted = [f for f in result.findings if include_tests or not f.properties.get("test_code")]
    return {
        "tool": result.tool,
        "version": result.version,
        "findings": len(counted),
        "by_severity": {s.value: sum(f.severity == s for f in counted) for s in Severity},
        "by_quantum_risk": {
            r.value: sum(f.quantum_risk == r for f in counted) for r in QuantumRisk
        },
        "by_rule": dict(Counter(f.rule_id for f in counted).most_common()),
        "errors": result.environment.get("errors", {}),
    }
