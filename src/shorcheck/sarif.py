"""SARIF 2.1.0 output for code scans, for GitHub code scanning and other SARIF viewers.

Mapping:

* every code rule becomes a ``reportingDescriptor`` with GitHub's
  ``security-severity`` score, so alerts get a critical/high/medium/low label;
* every matching line becomes one ``result``, so each line gets its own
  annotation (a finding in the JSON report groups all lines of one file);
* paths are relative to the git repository root (``%SRCROOT%``), also when a
  sub-folder was scanned, so GitHub can place them on the right file;
* test code (unless ``include_tests``) and post-quantum "good news" findings
  (severity info) are left out: they are inventory, not alerts.

No source snippet is copied into the SARIF file: viewers read the line from the
repository themselves, and the file stays free of anything secret-looking.
"""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .codescan.rules import CODE_RULES
from .model import Finding, ScanResult, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/Rounak183/shorcheck"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub maps >= 9.0 critical, >= 7.0 high, >= 4.0 medium, else low.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _rule_name(rule_id: str) -> str:
    """``PQC-CODE-KEX-001`` -> ``PqcCodeKex001`` (SARIF wants an identifier-like name)."""
    return "".join(p.capitalize() for p in rule_id.split("-"))


def _descriptor(rule_id: str) -> dict[str, Any]:
    r = CODE_RULES[rule_id]
    short = r.title.replace(": {algos}", "").replace("{algos}", "").strip()
    family = "post-quantum" if rule_id.startswith("PQC-") else "crypto-hygiene"
    return {
        "id": rule_id,
        "name": _rule_name(rule_id),
        "shortDescription": {"text": short},
        "fullDescription": {"text": r.description},
        "help": {
            "text": r.recommendation,
            "markdown": f"{r.description}\n\n**What to do:** {r.recommendation}",
        },
        "helpUri": f"{INFO_URI}#what-is-checked",
        "defaultConfiguration": {"level": _LEVEL[r.severity]},
        "properties": {
            "tags": ["security", "cryptography", family],
            "precision": "medium",
            "security-severity": _SECURITY_SEVERITY[r.severity],
            "quantum-risk": r.quantum_risk.value,
        },
    }


def _included(f: Finding, include_tests: bool) -> bool:
    if f.severity == Severity.INFO:
        return False
    return include_tests or not f.properties.get("test_code")


def render_sarif(result: ScanResult, *, include_tests: bool | None = None) -> str:
    """Render a code scan as a SARIF 2.1.0 log (one run).

    ``include_tests`` defaults to the scan's own ``--include-tests`` setting.
    """
    if result.environment.get("scan_type") != "code":
        raise ValueError("SARIF output is only available for code scans")
    if include_tests is None:
        include_tests = bool(result.environment.get("include_tests"))

    prefixes = {
        a.name: a.properties.get("path_in_repo") or ""
        for a in result.assets
        if a.type.value == "repository"
    }
    multi = len(prefixes) > 1
    findings = [f for f in result.findings if _included(f, include_tests)]
    rule_ids = sorted({f.rule_id for f in findings})
    index = {rid: i for i, rid in enumerate(rule_ids)}

    results = []
    for f in findings:
        repo = f.properties.get("repo", "")
        prefix = prefixes.get(repo, "")
        path = f"{prefix}{f.properties.get('path', '')}"
        if multi and not prefix:
            # Several repositories in one log: keep them apart by name.
            path = f"{repo}/{path}"
        for ev in f.evidence:
            line = ev.result.get("line") or 1
            algo = ev.result.get("algorithm", "")
            props: dict[str, Any] = {
                "quantum-risk": f.quantum_risk.value,
                "severity": f.severity.value,
                "algorithm": algo,
                "code-kind": f.properties.get("code_kind", ""),
            }
            for flag in ("likely_non_security", "possible_hybrid", "test_code"):
                if f.properties.get(flag):
                    props[flag.replace("_", "-")] = True
            message = f.title if not algo else f"{f.title.split(':')[0]}: {algo}"
            if ev.result.get("note") and ev.result["note"] not in message:
                message += f" ({ev.result['note']})"
            state = f.properties.get("baseline_state")
            baseline = {}
            if state:
                fresh = state == "new" or line in f.properties.get("new_lines", [])
                baseline = {"baselineState": "new" if fresh else "unchanged"}
            results.append(
                {
                    **baseline,
                    "ruleId": f.rule_id,
                    "ruleIndex": index[f.rule_id],
                    "level": _LEVEL[f.severity],
                    "message": {"text": message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                                "region": {"startLine": int(line)},
                            }
                        }
                    ],
                    "properties": props,
                }
            )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "shorcheck",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": INFO_URI,
                "rules": [_descriptor(rid) for rid in rule_ids],
            }
        },
        "automationDetails": {"id": "shorcheck/code/"},
        "results": results,
        "invocations": [
            {
                "executionSuccessful": not result.environment.get("errors"),
                "startTimeUtc": result.started_at,
                "endTimeUtc": result.finished_at,
                **(
                    {
                        "toolExecutionNotifications": [
                            {"level": "error", "message": {"text": f"could not scan {s}: {e}"}}
                            for s, e in result.environment["errors"].items()
                        ]
                    }
                    if result.environment.get("errors")
                    else {}
                ),
            }
        ],
    }
    log = {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
    return json.dumps(log, indent=2) + "\n"
