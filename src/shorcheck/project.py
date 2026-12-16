"""One report for a whole project: code and dependencies, live endpoints, cloud.

``shorcheck .`` runs the code scan (which includes the dependency scan), then the
endpoint and cloud scans the repository points to, and merges everything into one
:class:`~shorcheck.model.ScanResult` with ``environment["scan_type"] == "project"``.

Every asset and finding of the merged result carries ``properties["scan"]``: the
part it came from (``code``, ``endpoints``, ``aws``, ``gcp``). :func:`split` turns a
merged result back into its parts, so a renderer written for one kind of scan can
render its share. ``environment["coverage"]`` says what was checked, what was
skipped and why, so an empty report never reads as "all clear" by accident.
"""

from __future__ import annotations

from typing import Any

from . import __version__
from .model import ScanResult, utc_now

KINDS = ("code", "endpoints", "aws", "gcp")
KIND_LABEL = {
    "code": "Code",
    "dependencies": "Dependencies",
    "endpoints": "Live endpoints",
    "aws": "AWS",
    "gcp": "Google Cloud",
}


def kind_of(result: ScanResult) -> str:
    return result.environment.get("scan_type") or "endpoints"


def source_of(finding_or_kind: Any) -> str:
    """Code, dependencies, endpoints, aws or gcp: what a finding is about."""
    props = getattr(finding_or_kind, "properties", {}) or {}
    kind = props.get("scan", "code")
    rule = getattr(finding_or_kind, "rule_id", "")
    if kind == "code" and "-DEP-" in rule:
        return "dependencies"
    return kind


def merge(
    parts: list[ScanResult],
    coverage: list[dict[str, str]],
    *,
    include_tests: bool = False,
    started_at: str | None = None,
) -> ScanResult:
    assets, findings, targets = [], [], []
    limitations: list[str] = []
    notes: list[str] = []
    errors: dict[str, str] = {}
    envs = []
    for r in parts:
        kind = kind_of(r)
        for a in r.assets:
            a.properties["scan"] = kind
        for f in r.findings:
            f.properties["scan"] = kind
        assets += r.assets
        findings += r.findings
        targets += r.targets
        env = r.environment
        for x in env.get("limitations") or []:
            if x not in limitations:
                limitations.append(x)
        notes += [x for x in env.get("notes") or [] if x not in notes]
        for k, v in (env.get("errors") or {}).items():
            errors[f"{KIND_LABEL.get(kind, kind)}: {k}"] = v
        envs.append({"kind": kind, "targets": r.targets, "environment": env})
    order = {"code": 0, "endpoints": 1, "aws": 2, "gcp": 3}
    findings.sort(
        key=lambda f: (
            f.properties.get("test_code", False),
            f.severity.rank,
            order.get(f.properties.get("scan", ""), 9),
        )
    )
    return ScanResult(
        tool="shorcheck",
        version=__version__,
        started_at=started_at or (parts[0].started_at if parts else utc_now()),
        finished_at=utc_now(),
        targets=targets,
        environment={
            "scan_type": "project",
            "include_tests": include_tests,
            "coverage": coverage,
            "parts": envs,
            "limitations": limitations,
            **({"notes": notes} if notes else {}),
            **({"errors": errors} if errors else {}),
        },
        assets=assets,
        findings=findings,
    )


def split(result: ScanResult) -> list[ScanResult]:
    """The parts of a project result, each a ScanResult of its own kind."""
    if kind_of(result) != "project":
        return [result]
    out = []
    for part in result.environment.get("parts") or []:
        kind = part["kind"]
        out.append(
            ScanResult(
                tool=result.tool,
                version=result.version,
                started_at=result.started_at,
                finished_at=result.finished_at,
                targets=list(part.get("targets") or []),
                environment=dict(part.get("environment") or {}, scan_type=kind),
                assets=[a for a in result.assets if a.properties.get("scan") == kind],
                findings=[f for f in result.findings if f.properties.get("scan") == kind],
            )
        )
    return out


def part(result: ScanResult, kind: str) -> ScanResult | None:
    return next((p for p in split(result) if kind_of(p) == kind), None)
