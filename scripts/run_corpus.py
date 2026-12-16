#!/usr/bin/env python3
"""Scan every repository in a corpus list and write one summary.

    python scripts/run_corpus.py ~/Desktop/shorcheck-corpus-results
    python scripts/run_corpus.py OUT --list corpus/repos.txt --only jose --include-tests

Writes into OUT:
  SUMMARY.md          one table for all repos, then the top findings per repo
  <org>__<repo>.json  the full scan result per repo (the data model)
  <org>__<repo>.md    the full Markdown report per repo
  <org>__<repo>.html  the same as one HTML page with charts

Read-only like the scanner itself: repos are shallow-cloned into a temp folder
and deleted afterwards; nothing from them is executed.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))  # run from a checkout without installing

from shorcheck.codescan import scan_code  # noqa: E402
from shorcheck.codescan.source import repo_name  # noqa: E402
from shorcheck.htmlreport import render_html  # noqa: E402
from shorcheck.report import code_summary, render_code_markdown  # noqa: E402

TOP_FINDINGS = 10


def read_list(path: Path) -> list[tuple[str, str]]:
    """(url, comment) per non-empty, non-comment line."""
    repos = []
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        url, _, comment = line.partition("#")
        repos.append((url.strip(), comment.strip()))
    return repos


def slug(url: str) -> str:
    return repo_name(url).replace("/", "__")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", type=Path, help="output folder (created if missing)")
    ap.add_argument("--list", type=Path, default=ROOT / "corpus" / "repos.txt")
    ap.add_argument("--only", help="scan only repos whose URL contains this text")
    ap.add_argument("--include-tests", action="store_true", help="count test-code findings")
    args = ap.parse_args(argv)

    out = args.out.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    repos = [r for r in read_list(args.list) if not args.only or args.only in r[0]]
    rows, sections = [], []
    for url, why in repos:
        print(f"scanning {url} ...", file=sys.stderr, flush=True)
        t0 = time.monotonic()
        result = scan_code([url], include_tests=args.include_tests)
        wall = time.monotonic() - t0  # includes the clone
        (out / f"{slug(url)}.json").write_text(result.to_json() + "\n")
        (out / f"{slug(url)}.md").write_text(render_code_markdown(result))
        (out / f"{slug(url)}.html").write_text(render_html(result))
        errors = result.environment.get("errors", {})
        if errors:
            rows.append(f"| {repo_name(url)} | error: {errors[url]} | | | | | | |")
            continue
        repo = next(a for a in result.assets if a.type.value == "repository")
        s = code_summary(result, repo.id, args.include_tests)
        q, sev = s["by_quantum_risk"], s["by_severity"]
        rows.append(
            f"| [{s['repo']}]({slug(url)}.md) | `{(s['commit'] or '')[:10]}` | {s['files_scanned']} "
            f"| {wall:.1f} s | **{s['findings']}** "
            f"| {q['high']} / {q['medium']} / {q['low']} / {q['none']} "
            f"| {sev['critical'] + sev['high']} / {sev['medium']} / {sev['low']} / {sev['info']} "
            f"| {s['test_findings_excluded']} |"
        )
        counted = [
            f for f in result.findings if args.include_tests or not f.properties.get("test_code")
        ]
        lines = [f"## {s['repo']}", "", f"Why in the corpus: {why}", ""]
        lines.append("Rules: " + (", ".join(f"{k} {v}" for k, v in s["by_rule"].items()) or "none"))
        lines.append("")
        for f in counted[:TOP_FINDINGS]:
            ev = f.evidence[0].result
            lines.append(
                f"- {f.severity.value}/{f.quantum_risk.value} {f.rule_id} "
                f"`{f.properties['path']}:{ev['line']}` ({f.properties['code_kind']}): "
                f"{f.title} - `{ev['snippet'].replace('`', chr(39))}`"
            )
        if len(counted) > TOP_FINDINGS:
            lines.append(f"- ... {len(counted) - TOP_FINDINGS} more in {slug(url)}.md")
        lines.append("")
        sections.append("\n".join(lines))

    summary = [
        "# shorcheck code: corpus run",
        "",
        f"List: `{args.list.name}`; test code {'counted' if args.include_tests else 'not counted'}.",
        "",
        "| Repo | Commit | Files | Time | Findings | Quantum risk high / medium / low / none "
        "| Severity high+ / medium / low / info | Test findings (not counted) |",
        "|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        *sections,
    ]
    (out / "SUMMARY.md").write_text("\n".join(summary) + "\n")
    print(f"wrote {out / 'SUMMARY.md'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
