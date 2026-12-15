"""The public API in shorcheck.api is what other tools depend on: keep it stable."""

from pathlib import Path

from shorcheck import api

SAMPLE = Path(__file__).parent / "fixtures" / "code" / "sample_repo"


def test_public_names():
    for name in ["scan_code", "scan_endpoints", "render_markdown", "summarize", "ScanResult"]:
        assert hasattr(api, name)


def test_scan_code_summary_and_render():
    result = api.scan_code([str(SAMPLE)])
    summary = api.summarize(result)
    assert summary["tool"] == "shorcheck"
    assert summary["findings"] > 0
    assert set(summary["by_severity"]) >= {"high", "medium", "low"}
    assert sum(summary["by_quantum_risk"].values()) == summary["findings"]
    with_tests = api.summarize(result, include_tests=True)
    assert with_tests["findings"] >= summary["findings"]
    md = api.render_markdown(result)
    assert md.startswith("#")
    assert '"findings"' in result.to_json()


def test_scan_code_records_errors_instead_of_raising(tmp_path):
    result = api.scan_code([str(tmp_path / "does-not-exist")])
    assert api.summarize(result)["errors"]
