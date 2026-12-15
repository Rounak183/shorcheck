"""Diff mode (--baseline): matching findings across scans."""

from __future__ import annotations

import json

import pytest

from shorcheck.baseline import BaselineError, compare, is_changed, load_baseline
from shorcheck.cli import main
from shorcheck.codescan import scan_code
from shorcheck.model import (
    Asset,
    AssetType,
    Evidence,
    Finding,
    Owner,
    OwnerKind,
    QuantumRisk,
    ScanResult,
    Severity,
)
from shorcheck.report import render_markdown
from shorcheck.sarif import render_sarif

OWNER = Owner(OwnerKind.TEAM, "platform")

V1 = """\
from cryptography.hazmat.primitives.asymmetric import rsa, ec
import hashlib
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
digest = hashlib.md5(b"x").hexdigest()
"""
# Lines moved down, MD5 removed, two new key generations added.
V2 = """\
# a comment that moves every line
from cryptography.hazmat.primitives.asymmetric import rsa, ec
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
other = ec.generate_private_key(ec.SECP256R1())
sig = rsa.generate_private_key(public_exponent=65537, key_size=3072)
"""


def _code_scan(tmp_path, text: str) -> ScanResult:
    repo = tmp_path / "svc"
    repo.mkdir(exist_ok=True)
    (repo / "app.py").write_text(text)
    return scan_code([str(repo)])


def _baseline(tmp_path, result: ScanResult) -> dict:
    path = tmp_path / "baseline.json"
    path.write_text(result.to_json())
    return load_baseline(path)


def test_code_moved_lines_are_unchanged_new_lines_are_marked(tmp_path):
    base = _baseline(tmp_path, _code_scan(tmp_path, V1))
    result = _code_scan(tmp_path, V2)
    summary = compare(result, base)

    assert summary["new"] == 0
    assert summary["updated"] == 1
    assert [x["title"] for x in summary["fixed"]] == ["Weak hash function: MD5"]
    (sig,) = result.findings
    assert sig.properties["baseline_state"] == "updated"
    assert sig.properties["new_lines"] == [4, 5]


def test_same_code_twice_changes_nothing(tmp_path):
    base = _baseline(tmp_path, _code_scan(tmp_path, V1))
    result = _code_scan(tmp_path, V1)
    summary = compare(result, base)
    assert (summary["new"], summary["updated"], summary["fixed"]) == (0, 0, [])
    assert not any(is_changed(f) for f in result.findings)


def test_new_file_is_new(tmp_path):
    base = _baseline(tmp_path, _code_scan(tmp_path, V1))
    (tmp_path / "svc" / "other.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    result = _code_scan(tmp_path, V1)
    compare(result, base)
    states = {f.properties["path"]: f.properties["baseline_state"] for f in result.findings}
    assert states["other.py"] == "new"
    assert states["app.py"] == "unchanged"


def test_sarif_and_markdown_show_the_diff(tmp_path):
    base = _baseline(tmp_path, _code_scan(tmp_path, V1))
    result = _code_scan(tmp_path, V2)
    compare(result, base)

    results = json.loads(render_sarif(result))["runs"][0]["results"]
    by_line = {
        r["locations"][0]["physicalLocation"]["region"]["startLine"]: r["baselineState"]
        for r in results
    }
    assert by_line == {3: "unchanged", 4: "new", 5: "new"}

    md = render_markdown(result)
    assert "## Changes since the baseline" in md
    assert "new lines 4, 5" in md
    assert "Weak hash function: MD5" in md.split("## Changes since the baseline")[1]


def test_no_baseline_no_section_no_state(tmp_path):
    result = _code_scan(tmp_path, V1)
    assert "Changes since the baseline" not in render_markdown(result)
    assert "baselineState" not in render_sarif(result)
    assert all(is_changed(f) for f in result.findings)


def test_cli_fail_on_counts_only_new_findings(tmp_path, capsys):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x').hexdigest()\n")
    base = tmp_path / "base.json"
    assert main(["code", str(repo), "--format", "json", "--out", str(base)]) == 0
    assert main(["code", str(repo), "--fail-on", "medium", "--out", str(tmp_path / "a")]) == 1
    args = ["code", str(repo), "--fail-on", "medium", "--baseline", str(base)]
    assert main([*args, "--out", str(tmp_path / "b")]) == 0

    (repo / "new.py").write_text("import hashlib\nhashlib.md5(b'y').hexdigest()\n")
    assert main([*args, "--out", str(tmp_path / "c")]) == 1
    assert "new or worse finding(s)" in capsys.readouterr().err


def test_bad_baselines(tmp_path):
    with pytest.raises(BaselineError, match="not found"):
        load_baseline(tmp_path / "missing.json")
    (tmp_path / "x.json").write_text('{"hello": 1}')
    with pytest.raises(BaselineError, match="not a shorcheck JSON report"):
        load_baseline(tmp_path / "x.json")
    (tmp_path / "x.md").write_text("# report")
    with pytest.raises(BaselineError, match="cannot read"):
        load_baseline(tmp_path / "x.md")

    code = _code_scan(tmp_path, V1)
    with pytest.raises(BaselineError, match="code scan"):
        compare(_endpoint_scan("a" * 16), _baseline(tmp_path, code))


def test_cli_bad_baseline_exits_2(tmp_path, capsys):
    repo = tmp_path / "svc"
    repo.mkdir()
    assert main(["code", str(repo), "--baseline", str(tmp_path / "nope.json")]) == 2
    assert "baseline file not found" in capsys.readouterr().err


# --- endpoint and cloud scans -------------------------------------------------


def _ev(ok: bool = True) -> Evidence:
    return Evidence(method="m", target="t", timestamp="2026-12-15T00:00:00Z", result={}, ok=ok)


def _finding(rule: str, asset_id: str, severity=Severity.MEDIUM) -> Finding:
    return Finding(
        rule_id=rule,
        title=rule,
        severity=severity,
        quantum_risk=QuantumRisk.MEDIUM,
        asset_id=asset_id,
        owner=OWNER,
        description="",
        recommendation="",
        evidence=[_ev()],
    )


def _endpoint_scan(cert_fp: str, kex_severity=Severity.HIGH) -> ScanResult:
    endpoint = Asset(
        "tls:example.com:443", AssetType.ENDPOINT, "example.com", OWNER, evidence=[_ev()]
    )
    cert = Asset(
        f"cert:{cert_fp}",
        AssetType.CERTIFICATE,
        "CN=example.com",
        OWNER,
        properties={"endpoint": endpoint.id},
    )
    return ScanResult(
        tool="shorcheck",
        version="0",
        started_at="s",
        finished_at="f",
        targets=["example.com:443"],
        environment={},
        assets=[endpoint, cert],
        findings=[
            _finding("PQC-TLS-001", endpoint.id, kex_severity),
            _finding("PQC-CERT-001", cert.id),
        ],
    )


def test_renewed_certificate_is_not_new(tmp_path):
    base = _baseline(tmp_path, _endpoint_scan("a" * 16, Severity.MEDIUM))
    result = _endpoint_scan("b" * 16, Severity.HIGH)
    summary = compare(result, base)
    states = {f.rule_id: f.properties["baseline_state"] for f in result.findings}
    assert states == {"PQC-TLS-001": "updated", "PQC-CERT-001": "unchanged"}
    assert result.findings[0].properties["baseline_severity"] == "medium"
    assert summary["fixed"] == []


def test_endpoint_not_scanned_again_is_not_fixed(tmp_path):
    base = _baseline(tmp_path, _endpoint_scan("a" * 16))
    empty = ScanResult("shorcheck", "0", "s", "f", ["other.org:443"], {}, [], [])
    summary = compare(empty, base)
    assert summary["fixed"] == []
    assert summary["out_of_scope"] == 2


def _gcp_scan(findings: list[Finding], kms_status: str = "ok") -> ScanResult:
    project = Asset(
        "gcp:p1",
        AssetType.CLOUD_PROJECT,
        "GCP project p1",
        OWNER,
        properties={
            "project": "p1",
            "collectors": {"load-balancers": {"status": "ok"}, "cloud-kms": {"status": kms_status}},
        },
    )
    return ScanResult(
        "shorcheck", "0", "s", "f", ["gcp://p1"], {"scan_type": "gcp"}, [project], findings
    )


def test_gcp_fixed_only_when_every_collector_ran(tmp_path):
    key = "gcp:p1:kms:global/ring/key"
    base = _baseline(tmp_path, _gcp_scan([_finding("PQC-GCP-KMS-001", key)]))

    summary = compare(_gcp_scan([]), base)
    assert [x["asset_id"] for x in summary["fixed"]] == [key]

    summary = compare(_gcp_scan([], kms_status="permission-denied"), base)
    assert summary["fixed"] == []
    assert len(summary["unverified"]) == 1
    md = render_markdown(_with(summary))
    assert "could not be re-checked" in md


def _with(summary: dict) -> ScanResult:
    result = _gcp_scan([])
    result.environment["baseline"] = summary
    return result
