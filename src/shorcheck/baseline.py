"""Diff mode: compare a scan with an earlier one (the baseline) and mark what changed.

A baseline is the JSON report of an earlier scan (``--format json``). Every finding
of the new scan gets ``properties["baseline_state"]``:

* ``new``: no matching finding in the baseline;
* ``updated``: it matches, but got worse: a higher severity or, for code, new
  matching lines (``properties["new_lines"]`` lists them);
* ``unchanged``: it was already in the baseline.

Findings of the baseline that are gone are *fixed*, but only when the new scan
looked at the same thing: a repository, endpoint or Google Cloud project that was
not scanned this time, or whose scan failed, proves nothing.

Matching does not use line numbers, so moving code around does not make findings
"new". A code finding is matched on (rule, file path inside the repository); its
lines are matched on (algorithm, a hash of the redacted snippet). Cloud and
endpoint findings are matched on (rule, asset id); a TLS certificate is matched by
the endpoint that presents it, so a renewed certificate is not a new finding.

``--fail-on`` then only counts new and updated findings: the tool can be switched
on in CI without first fixing everything that is already there.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .model import ScanResult, Severity

NEW, UPDATED, UNCHANGED = "new", "updated", "unchanged"
_RANK = {s.value: s.rank for s in Severity}


class BaselineError(ValueError):
    """The baseline file is missing, unreadable or not a matching shorcheck JSON report."""


def load_baseline(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise BaselineError(f"baseline file not found: {path}") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from None
    if not isinstance(data, dict) or data.get("tool") != "shorcheck" or "findings" not in data:
        raise BaselineError(f"{path} is not a shorcheck JSON report (make one with --format json)")
    data.setdefault("_file", str(path))
    return data


class _Scan:
    """Index of one scan (as a plain dict) for matching."""

    def __init__(self, scan: dict[str, Any]) -> None:
        self.type = (scan.get("environment") or {}).get("scan_type") or "endpoints"
        self.errors = (scan.get("environment") or {}).get("errors") or {}
        self.assets = {a["id"]: a for a in scan.get("assets", [])}
        self.repos = {a["name"]: a for a in scan.get("assets", []) if a.get("type") == "repository"}
        self.multi_repo = len(self.repos) > 1
        self.findings = scan.get("findings", [])

    def kind(self, f: dict[str, Any]) -> str:
        """The kind of scan a finding comes from (a project scan holds several)."""
        if self.type == "project":
            return (f.get("properties") or {}).get("scan") or "code"
        return self.type

    def subject(self, f: dict[str, Any]) -> str:
        """What the finding is about, stable across scans."""
        props = f.get("properties") or {}
        if self.kind(f) == "code":
            repo = props.get("repo", "")
            prefix = (self.repos.get(repo, {}).get("properties") or {}).get("path_in_repo") or ""
            where = f"{prefix}{props.get('path', '')}"
            return f"{repo}/{where}" if self.multi_repo else where
        asset = self.assets.get(f["asset_id"], {})
        endpoint = (asset.get("properties") or {}).get("endpoint")
        if asset.get("type") == "certificate" and endpoint:
            return f"cert@{endpoint}"
        return f["asset_id"]

    def key(self, f: dict[str, Any]) -> str:
        key = f"{f['rule_id']}|{self.subject(f)}"
        if (f.get("properties") or {}).get("likely_non_security"):
            # One file can hold a security and a non-security finding of one rule.
            key += "|non-security"
        return key

    def scope(self, f: dict[str, Any]) -> str:
        """The thing that has to be scanned again to tell whether ``f`` is fixed."""
        kind = self.kind(f)
        if kind == "code":
            scope = (f.get("properties") or {}).get("repo", "")
        elif kind in ("gcp", "aws"):
            prefix = f"{kind}:"
            scope = f["asset_id"].split(":")[1] if f["asset_id"].startswith(prefix) else ""
        else:
            subject = self.subject(f)
            scope = subject.split("@", 1)[1] if subject.startswith("cert@") else f["asset_id"]
        return f"{kind}\x1f{scope}"

    def scope_state(self, scope: str) -> str:
        """``ok``, ``failed`` (scanned, but not completely) or ``absent``."""
        kind, _, scope = scope.partition("\x1f")
        if kind == "code":
            if not self.repos:
                return "absent"
            if scope in self.repos or (not self.multi_repo and len(self.repos) == 1):
                return "ok"
            return "failed" if self.errors else "absent"
        if kind in ("gcp", "aws"):
            project = self.assets.get(f"{kind}:{scope}")
            if not project:
                return "failed" if any(scope in k for k in self.errors) else "absent"
            statuses = (project.get("properties") or {}).get("collectors") or {}
            return "ok" if all(s.get("status") == "ok" for s in statuses.values()) else "failed"
        asset = self.assets.get(scope)
        if not asset:
            return "absent"
        return "ok" if all(e.get("ok", True) for e in asset.get("evidence", [])) else "failed"


def _line_key(ev: dict[str, Any]) -> str:
    r = ev.get("result") or {}
    snippet = re.sub(r"\s+", " ", str(r.get("snippet", ""))).strip()
    digest = hashlib.sha256(snippet.encode()).hexdigest()[:16]
    return f"{r.get('algorithm', '')}|{digest}"


def compare(result: ScanResult, baseline: dict[str, Any]) -> dict[str, Any]:
    """Mark every finding of ``result`` against ``baseline``; return the summary.

    The summary is also stored as ``result.environment["baseline"]``.
    """
    current = _Scan(result.to_dict())
    base = _Scan(baseline)
    if current.type != base.type:
        raise BaselineError(f"the baseline is a {base.type} scan, this is a {current.type} scan")

    by_key: dict[str, dict[str, Any]] = {}
    for f in base.findings:
        by_key.setdefault(base.key(f), f)

    counts = Counter()
    seen: set[str] = set()
    for obj, f in zip(result.findings, current.findings, strict=True):
        k = current.key(f)
        seen.add(k)
        old = by_key.get(k)
        state = NEW
        if old is not None:
            state = UNCHANGED
            if _RANK.get(f["severity"], 9) < _RANK.get(old["severity"], 9):
                state = UPDATED
                obj.properties["baseline_severity"] = old["severity"]
            if current.kind(f) == "code":
                left = Counter(_line_key(e) for e in old.get("evidence", []))
                new_lines = []
                for e in f.get("evidence", []):
                    lk = _line_key(e)
                    if left[lk] > 0:
                        left[lk] -= 1
                    else:
                        new_lines.append((e.get("result") or {}).get("line"))
                if new_lines:
                    state = UPDATED
                    obj.properties["new_lines"] = new_lines
        obj.properties["baseline_state"] = state
        counts[state] += 1

    fixed, unverified, out_of_scope = [], [], 0
    for k, f in by_key.items():
        if k in seen:
            continue
        status = current.scope_state(base.scope(f))
        item = {
            "rule_id": f["rule_id"],
            "title": f.get("title", ""),
            "severity": f.get("severity", ""),
            "asset_id": f["asset_id"],
            "subject": base.subject(f),
        }
        if status == "ok":
            fixed.append(item)
        elif status == "failed":
            unverified.append(item)
        else:
            out_of_scope += 1

    summary = {
        "file": baseline.get("_file", ""),
        "baseline_started_at": baseline.get("started_at", ""),
        "baseline_version": baseline.get("version", ""),
        NEW: counts[NEW],
        UPDATED: counts[UPDATED],
        UNCHANGED: counts[UNCHANGED],
        "fixed": fixed,
        "unverified": unverified,
        "out_of_scope": out_of_scope,
    }
    result.environment["baseline"] = summary
    return summary


def is_changed(finding) -> bool:
    """True when ``finding`` is new or got worse; True when no baseline was used."""
    return finding.properties.get("baseline_state", NEW) in (NEW, UPDATED)


def markdown_section(result: ScanResult) -> list[str]:
    """``## Changes since the baseline`` for the Markdown reports ([] without a baseline)."""
    b = result.environment.get("baseline")
    if not b:
        return []
    out = ["## Changes since the baseline", ""]
    when = f", scanned {b['baseline_started_at']}" if b.get("baseline_started_at") else ""
    out.append(
        f"Compared with `{Path(b['file']).name}`{when}: **{b[NEW]} new**, "
        f"**{b[UPDATED]} worse**, {b[UNCHANGED]} unchanged, {len(b['fixed'])} fixed."
    )
    out.append("")
    changed = [f for f in result.findings if is_changed(f)]
    if changed:
        out += ["| Change | Severity | Finding | Where |", "|---|---|---|---|"]
        for f in changed:
            state = f.properties["baseline_state"]
            if state == UPDATED and f.properties.get("new_lines"):
                lines = ", ".join(str(n) for n in f.properties["new_lines"])
                state = f"new lines {lines}"
            elif state == UPDATED:
                state = f"worse (was {f.properties.get('baseline_severity', '?')})"
            where = f.properties.get("path") or f.asset_id
            out.append(f"| {state} | {f.severity.value} | {_cell(f.title)} | `{_cell(where)}` |")
        out.append("")
    if b["fixed"]:
        out += ["Fixed since the baseline:", ""]
        out += [f"- {_cell(x['title'])} (`{_cell(x['subject'])}`)" for x in b["fixed"]]
        out.append("")
    if b["unverified"]:
        out.append(
            f"{len(b['unverified'])} finding(s) of the baseline could not be re-checked "
            "because part of this scan failed; they are not counted as fixed."
        )
        out.append("")
    return out


def with_section(lines: list[str], result: ScanResult) -> list[str]:
    """Insert :func:`markdown_section` before the first ``## `` heading of a report."""
    section = markdown_section(result)
    if not section:
        return lines
    i = next((n for n, line in enumerate(lines) if line.startswith("## ")), len(lines))
    return lines[:i] + section + lines[i:]


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")
