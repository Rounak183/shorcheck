"""SARIF output and --fail-on for code scans."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import pytest

from shorcheck import cli
from shorcheck.codescan import scan_code
from shorcheck.codescan.hits import PQ
from shorcheck.model import ScanResult
from shorcheck.sarif import render_sarif

SAMPLE = pathlib.Path(__file__).parent / "fixtures" / "code" / "sample_repo"


@pytest.fixture(scope="module")
def sample_result():
    return scan_code([str(SAMPLE)])


def _log(result, **kw):
    return json.loads(render_sarif(result, **kw))


def test_sarif_structure(sample_result):
    log = _log(sample_result)
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "shorcheck"
    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == sorted(set(rule_ids))
    for rule in driver["rules"]:
        assert (
            rule["shortDescription"]["text"] and "{algos}" not in rule["shortDescription"]["text"]
        )
        assert float(rule["properties"]["security-severity"]) > 0
    assert run["results"]
    for res in run["results"]:
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert loc["region"]["startLine"] >= 1
        assert not loc["artifactLocation"]["uri"].startswith("/")


def test_one_result_per_evidence_line(sample_result):
    counted = [
        f
        for f in sample_result.findings
        if f.severity.value != "info" and not f.properties.get("test_code")
    ]
    results = _log(sample_result)["runs"][0]["results"]
    assert len(results) == sum(len(f.evidence) for f in counted)


def test_info_and_test_code_left_out(sample_result):
    results = _log(sample_result)["runs"][0]["results"]
    assert all(r["ruleId"] != PQ for r in results)
    assert not any(r["properties"].get("test-code") for r in results)
    if any(f.properties.get("test_code") for f in sample_result.findings):
        with_tests = _log(sample_result, include_tests=True)["runs"][0]["results"]
        assert len(with_tests) > len(results)
        assert any(r["properties"].get("test-code") for r in with_tests)


def test_paths_relative_to_git_root(sample_result):
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in _log(sample_result)["runs"][0]["results"]
    }
    if shutil.which("git") and _in_git(SAMPLE):
        assert all(u.startswith("tests/fixtures/code/sample_repo/") for u in uris)
    assert any(u.endswith("app/crypto_use.py") for u in uris)


def _in_git(path: pathlib.Path) -> bool:
    try:
        subprocess.run(
            ["git", "rev-parse", "--show-prefix"], cwd=path, check=True, capture_output=True
        )
    except (OSError, subprocess.CalledProcessError):
        return False
    return True


def test_plain_folder_paths(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x').hexdigest()\n")
    log = _log(scan_code([str(tmp_path)]))
    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in log["runs"][0]["results"]
    ]
    assert uris == ["a.py"]


def test_no_secrets_or_snippets_in_sarif(sample_result):
    text = render_sarif(sample_result, include_tests=True)
    assert "TUlJRmFr" not in text
    assert "PRIVATE KEY" not in text
    assert "snippet" not in text
    # the fixture's DB URL password must not appear
    assert "hunter2" not in text and "s3cret" not in text


def test_endpoint_scan_refused():
    result = ScanResult("shorcheck", "0", "t", "t", [], environment={})
    with pytest.raises(ValueError):
        render_sarif(result)


def test_cli_sarif_and_fail_on(tmp_path, capsys):
    out = tmp_path / "r.sarif"
    assert cli.main(["code", str(SAMPLE), "--format", "sarif", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["runs"][0]["results"]
    assert cli.main(["code", str(SAMPLE), "--format", "json", "--fail-on", "high"]) == 1
    assert "severity high or worse" in capsys.readouterr().err


def test_fail_on_passes_when_clean(tmp_path):
    (tmp_path / "ok.py").write_text("import hashlib\nhashlib.sha256(b'x')\n")
    assert cli.main(["code", str(tmp_path), "--format", "json", "--fail-on", "low"]) == 0
