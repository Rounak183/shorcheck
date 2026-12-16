"""Command line: ``shorcheck`` (fun alias: ``portero``).

shorcheck .                              # this project: code, dependencies, the hostnames it
                                         # serves and its AWS / GCP account (asked for)
shorcheck https://github.com/org/repo    # a public repo
shorcheck example.com                    # a live TLS endpoint
shorcheck . -y --aws-profile p --gcp-project id   # the same without questions (CI)

The HTML report is saved as shorcheck-NAME.html in the current folder and opened.

Every option, via subcommands:

shorcheck scan cloudflare.com google.com:8443 --ssh github.com:22 --format md --out report.md
shorcheck code ./my-service https://github.com/org/repo --owner payments --format json
shorcheck code . --format sarif --out shorcheck.sarif --fail-on high
shorcheck code . --format cbom --out cbom.json
shorcheck code . --format html --out report.html     # charts + filters, opens in a browser
shorcheck gcp --project my-project --format md --out gcp.md
shorcheck aws --profile my-profile --region eu-west-1 --out aws.md
shorcheck code . --format json --out baseline.json        # once
shorcheck code . --baseline baseline.json --fail-on high  # later: only new findings fail
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import webbrowser
from pathlib import Path

from . import __version__
from .baseline import BaselineError, compare, is_changed, load_baseline
from .cbom import render_cbom
from .codescan import scan_code
from .codescan.source import repo_name
from .htmlreport import render_html
from .model import Severity
from .report import render_json, render_markdown
from .sarif import render_sarif
from .scanner import parse_target, scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shorcheck",
        usage="shorcheck PATH | GIT_URL | HOST [...]   (or: shorcheck {scan,code,gcp,aws} ...)",
        description="shorcheck: post-quantum cryptography inventory for code, cloud and "
        "live endpoints. Read-only: it never completes a key exchange or logs in.",
        epilog="Simplest use: shorcheck PATH | GIT_URL | HOST ... A folder or https git URL "
        "is scanned as a project (code, dependencies, then the hostnames and cloud account it "
        "points to, asking first); a hostname as a live TLS endpoint, ssh://host as SSH. The "
        "report is saved as shorcheck-NAME.html in the current folder and opened. "
        "Run 'shorcheck . --help' for the project options.",
    )
    parser.add_argument("--version", action="version", version=f"shorcheck {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="{scan,code,gcp,aws}")

    s = sub.add_parser("scan", help="probe TLS (and optionally SSH) endpoints")
    s.add_argument("hosts", nargs="*", metavar="HOST[:PORT]", help="TLS endpoints to probe")
    s.add_argument("--port", type=int, default=443, help="default TLS port (default: 443)")
    s.add_argument(
        "--ssh",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="SSH endpoint to probe (repeatable; default port 22)",
    )
    s.add_argument(
        "--format",
        choices=["md", "html", "json", "cbom"],
        default=None,
        help="report format (default: html, saved in the current folder and opened; "
        "html: one self-contained page with charts; "
        "cbom: CycloneDX 1.6 cryptography bill of materials)",
    )
    s.add_argument(
        "--out",
        metavar="FILE",
        help="where to write the report (format from the extension: .html .md .json .sarif "
        ".cdx.json); default: shorcheck-NAME.html in the current folder",
    )
    s.add_argument("--no-open", action="store_true", help="do not open the HTML report")
    s.add_argument("--owner", help="team that owns these endpoints (recorded on every item)")
    s.add_argument("--no-dns", action="store_true", help="skip the DNSSEC check")
    s.add_argument(
        "--baseline",
        metavar="FILE",
        help="JSON report of an earlier scan: mark findings as new, worse, unchanged or "
        "fixed, and let --fail-on count only new and worse ones",
    )
    s.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity if s != Severity.INFO],
        metavar="SEVERITY",
        help="exit with status 1 if a finding of this severity or worse is found",
    )
    s.add_argument("--timeout", type=float, default=5.0, help="per-connection timeout in seconds")

    c = sub.add_parser(
        "code",
        help="scan source code and config (local folders or public https git URLs)",
        description="Find cryptography in source code and configuration. Read-only: "
        "files are read as text; nothing is executed or installed. Git URLs are "
        "shallow-cloned into a temporary folder that is deleted afterwards.",
    )
    c.add_argument("sources", nargs="+", metavar="PATH|GIT_URL", help="folders or https git URLs")
    c.add_argument("--owner", help="team that owns this code (otherwise CODEOWNERS is used)")
    c.add_argument(
        "--format",
        choices=["md", "html", "json", "sarif", "cbom"],
        default=None,
        help="report format (default: html, saved in the current folder and opened; "
        "html: one self-contained page with charts; "
        "sarif: SARIF 2.1.0 for GitHub code scanning; "
        "cbom: CycloneDX 1.6 cryptography bill of materials)",
    )
    c.add_argument(
        "--out",
        metavar="FILE",
        help="where to write the report (format from the extension: .html .md .json .sarif "
        ".cdx.json); default: shorcheck-NAME.html in the current folder",
    )
    c.add_argument("--no-open", action="store_true", help="do not open the HTML report")
    c.add_argument(
        "--include-tests",
        action="store_true",
        help="count findings in test code in the summary (they are always listed)",
    )
    c.add_argument(
        "--baseline",
        metavar="FILE",
        help="JSON report of an earlier scan: mark findings as new, worse, unchanged or "
        "fixed, and let --fail-on count only new and worse ones",
    )
    c.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity if s != Severity.INFO],
        metavar="SEVERITY",
        help="exit with status 1 if a finding of this severity or worse is found "
        "(critical, high, medium, low; test code counts only with --include-tests)",
    )

    g = sub.add_parser(
        "gcp",
        help="read the crypto configuration of Google Cloud projects (read-only)",
        description="Inventory load balancer SSL policies, certificates, Cloud SQL TLS, "
        "Cloud KMS keys and service-account keys. Read-only: only GET API calls. "
        "Credentials: Application Default Credentials (pip install shorcheck[gcp]) or "
        "the gcloud CLI.",
    )
    g.add_argument(
        "--project",
        action="append",
        required=True,
        metavar="PROJECT_ID",
        help="project to scan (repeatable)",
    )
    g.add_argument("--owner", help="team that owns these projects (recorded on every item)")
    g.add_argument(
        "--no-endpoint-check",
        action="store_true",
        help="do not test the TLS of the Google endpoints in use (Cloud Storage, Firestore, "
        "Spanner, Bigtable)",
    )
    g.add_argument(
        "--only",
        action="append",
        metavar="COLLECTOR",
        choices=[
            "load-balancers",
            "certificate-manager",
            "cloud-sql",
            "cloud-kms",
            "service-account-keys",
            "cloud-storage",
            "firestore",
            "spanner",
            "bigtable",
            "memorystore",
            "alloydb",
        ],
        help="run only this collector (repeatable)",
    )
    g.add_argument(
        "--format",
        choices=["md", "html", "json", "cbom"],
        default=None,
        help="report format (default: html, or from the --out extension)",
    )
    g.add_argument(
        "--out",
        metavar="FILE",
        help="where to write the report (format from the extension: .html .md .json .sarif "
        ".cdx.json); default: shorcheck-NAME.html in the current folder",
    )
    g.add_argument("--no-open", action="store_true", help="do not open the HTML report")
    g.add_argument(
        "--baseline",
        metavar="FILE",
        help="JSON report of an earlier scan: mark findings as new, worse, unchanged or "
        "fixed, and let --fail-on count only new and worse ones",
    )
    g.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity if s != Severity.INFO],
        metavar="SEVERITY",
        help="exit with status 1 if a finding of this severity or worse is found",
    )

    a = sub.add_parser(
        "aws",
        help="read the crypto configuration of an AWS account (read-only)",
        description="Inventory load balancer and CloudFront TLS policies, API Gateway "
        "domains, ACM/IAM certificates, KMS keys, RDS TLS settings and EC2 key pairs. "
        "Read-only: only Describe/List/Get API calls. Credentials: the normal AWS chain "
        "(pip install shorcheck[aws]).",
    )
    a.add_argument(
        "--profile",
        action="append",
        help="AWS profile to use (repeatable, one per account; default: the normal AWS chain)",
    )
    a.add_argument(
        "--region",
        action="append",
        metavar="REGION",
        help="region to scan (repeatable; default: every region enabled for the account)",
    )
    a.add_argument("--owner", help="team that owns this account (recorded on every item)")
    a.add_argument(
        "--no-endpoint-check",
        action="store_true",
        help="do not test the TLS of the AWS service endpoints in use (S3, DynamoDB)",
    )
    a.add_argument(
        "--only",
        action="append",
        metavar="COLLECTOR",
        choices=[
            "load-balancers",
            "classic-load-balancers",
            "cloudfront",
            "api-gateway",
            "acm",
            "iam-server-certificates",
            "kms",
            "rds",
            "ec2-key-pairs",
            "s3",
            "dynamodb",
        ],
        help="run only this collector (repeatable)",
    )
    a.add_argument(
        "--format",
        choices=["md", "html", "json", "cbom"],
        default=None,
        help="report format (default: html, or from the --out extension)",
    )
    a.add_argument(
        "--out",
        metavar="FILE",
        help="where to write the report (format from the extension: .html .md .json .sarif "
        ".cdx.json); default: shorcheck-NAME.html in the current folder",
    )
    a.add_argument("--no-open", action="store_true", help="do not open the HTML report")
    a.add_argument(
        "--baseline",
        metavar="FILE",
        help="JSON report of an earlier scan: mark findings as new, worse, unchanged or "
        "fixed, and let --fail-on count only new and worse ones",
    )
    a.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity if s != Severity.INFO],
        metavar="SEVERITY",
        help="exit with status 1 if a finding of this severity or worse is found",
    )
    return parser


_EXT_FORMATS = [
    (".cdx.json", "cbom"),
    (".html", "html"),
    (".htm", "html"),
    (".md", "md"),
    (".markdown", "md"),
    (".sarif", "sarif"),
    (".sarif.json", "sarif"),
    (".json", "json"),
]


def _format_for(out: str | None, fmt: str | None) -> str:
    """--format wins; else the --out extension; else HTML."""
    if fmt:
        return fmt
    if out:
        low = out.lower()
        for ext, f in _EXT_FORMATS:
            if low.endswith(ext):
                return f
    return "html"


def _stem(name: str) -> str:
    return re.sub(r"[^\w.-]+", "_", name).strip("._") or "report"


def _should_open(args) -> bool:
    return not (
        getattr(args, "no_open", False)
        or os.environ.get("CI")
        or os.environ.get("SHORCHECK_NO_OPEN")
    )


def _deliver(result, args, name: str, summary: str, allowed: tuple[str, ...]) -> bool:
    """Render and write the report. Returns False on a bad format for this command.

    No --out and no --format: HTML saved as shorcheck-NAME.html in the current folder,
    then opened in the browser. --format without --out: printed to stdout (scripts).
    """
    fmt = _format_for(args.out, args.format)
    if fmt not in allowed:
        print(
            f"shorcheck: format {fmt} is not available here ({', '.join(allowed)})", file=sys.stderr
        )
        return False
    text = _render(result, fmt)
    out = args.out
    if not out and args.format is None:
        out = str(Path.cwd() / f"shorcheck-{_stem(name)}.html")
    if not out:
        sys.stdout.write(text)
        return True
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {out}: {summary}", file=sys.stderr)
    if fmt == "html" and _should_open(args):
        try:
            webbrowser.open(Path(out).resolve().as_uri())
        except Exception:  # no browser (server, CI): the file is still written
            pass
    return True


def _many(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{names[0]}-and-{len(names) - 1}-more"


SUBCOMMANDS = ("scan", "code", "gcp", "aws")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        build_parser().print_help(sys.stderr)
        return 2
    if argv and argv[0] not in SUBCOMMANDS and not argv[0].startswith("-"):
        return _main_simple(argv)
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if not args.hosts and not args.ssh:
            parser.error("scan: give at least one HOST or --ssh HOST")
        try:
            tls_targets = [parse_target(h, args.port) for h in args.hosts]
            ssh_targets = [parse_target(h, 22) for h in args.ssh]
        except ValueError as exc:
            parser.error(f"bad target: {exc}")
        return _run_endpoints(args, tls_targets, ssh_targets)
    if args.command in ("gcp", "aws"):
        if args.command == "gcp":
            from .gcp import scan_gcp

            result = scan_gcp(
                args.project,
                owner=args.owner,
                only=args.only,
                probe_endpoints=not args.no_endpoint_check,
            )
            name = _many(args.project)
        else:
            from .aws import scan_aws

            if args.profile and len(args.profile) > 1:
                from .aws import scan_aws_accounts

                result = scan_aws_accounts(
                    args.profile,
                    regions=args.region,
                    owner=args.owner,
                    only=args.only,
                    probe_endpoints=not args.no_endpoint_check,
                )
                name = "aws-" + "-".join(args.profile)
            else:
                result = scan_aws(
                    profile=args.profile[0] if args.profile else None,
                    regions=args.region,
                    owner=args.owner,
                    only=args.only,
                    probe_endpoints=not args.no_endpoint_check,
                )
                acct = next((a for a in result.assets if a.type.value == "cloud-project"), None)
                name = "aws-" + str(acct.properties.get("account") if acct else "account")
        if args.baseline and not _apply_baseline(result, args.baseline):
            return 2
        summary = f"{len(result.assets)} assets, {len(result.findings)} findings"
        if not _deliver(result, args, name, summary, ("md", "html", "json", "cbom")):
            return 2
        if result.environment.get("errors"):
            for proj, err in result.environment["errors"].items():
                print(f"could not scan {proj}: {err}", file=sys.stderr)
            return 2
        if args.fail_on and _failing(result.findings, args.fail_on, include_tests=True):
            return 1
        return 0
    return _run_code(args, args.sources)


def _run_endpoints(args, tls_targets, ssh_targets) -> int:
    result = scan(
        tls_targets,
        ssh_targets,
        dns=not args.no_dns,
        owner=args.owner,
        timeout=args.timeout,
    )
    if args.baseline and not _apply_baseline(result, args.baseline):
        return 2
    names = [h for h, _ in tls_targets] + [h for h, _ in ssh_targets]
    summary = f"{len(result.assets)} assets, {len(result.findings)} findings"
    if not _deliver(result, args, _many(names), summary, ("md", "html", "json", "cbom")):
        return 2
    if args.fail_on and _failing(result.findings, args.fail_on, include_tests=True):
        return 1
    return 0


def _run_code(args, sources: list[str]) -> int:
    result = scan_code(sources, owner=args.owner, include_tests=args.include_tests)
    if args.baseline and not _apply_baseline(result, args.baseline):
        return 2
    counted = sum(
        1 for f in result.findings if args.include_tests or not f.properties.get("test_code")
    )
    summary = f"{len(result.findings)} findings in {len(sources)} source(s)"
    if counted != len(result.findings):
        summary += f" ({counted} outside test code)"
    errors = result.environment.get("errors") or {}
    for src, err in errors.items():
        print(f"could not scan {src}: {err}", file=sys.stderr)
    if errors and len(errors) == len(sources):
        return 2  # nothing was scanned: no report
    names = [repo_name(src).rsplit("/", 1)[-1] for src in sources]
    if not _deliver(result, args, _many(names), summary, ("md", "html", "json", "sarif", "cbom")):
        return 2
    if args.fail_on and _failing(result.findings, args.fail_on, args.include_tests):
        return 1
    return 0


# --- the simple form: shorcheck TARGET ... -----------------------------------------------

_HOST = re.compile(r"(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d{1,5})?")


def classify(target: str) -> tuple[str, str]:
    """``("code", source)``, ``("tls", host[:port])`` or ``("ssh", host[:port])``.

    An existing folder or a git URL (https://host/org/repo) is code; ``ssh://host`` is
    an SSH endpoint; ``https://host`` or a bare hostname is a live TLS endpoint.
    """
    if target.startswith("ssh://"):
        return "ssh", target[len("ssh://") :].rstrip("/")
    if target.startswith(("https://", "http://")):
        rest = target.split("://", 1)[1]
        host, _, path = rest.partition("/")
        if len([p for p in path.split("/") if p]) >= 2 or path.endswith(".git"):
            if target.startswith("http://"):
                raise ValueError(f"{target}: only https git URLs can be cloned")
            return "code", target
        return "tls", host
    path = os.path.expanduser(target)
    if os.path.exists(path):
        return "code", path
    if _HOST.fullmatch(target):
        return "tls", target
    raise ValueError(f"{target}: not a folder, an https git URL or a hostname")


def _simple_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shorcheck",
        usage="shorcheck PATH | GIT_URL | HOST [...] [options]",
        description="Scan a project: its code and dependencies, the hostnames it serves "
        "and the AWS / Google Cloud account it deploys to (asked for, or given as options). "
        "A hostname on its own is checked as a live TLS endpoint (ssh://host for SSH). "
        "The report is saved as shorcheck-NAME.html in the current folder and opened.",
        epilog="Subcommands (scan, code, gcp, aws) give every option of one kind of scan.",
    )
    p.add_argument("targets", nargs="+", metavar="TARGET")
    p.add_argument(
        "--out",
        metavar="FILE",
        help="where to write the report (format from the extension: .html .md .json .sarif "
        ".cdx.json)",
    )
    p.add_argument("--format", choices=["md", "html", "json", "sarif", "cbom"], default=None)
    p.add_argument("--no-open", action="store_true", help="do not open the HTML report")
    p.add_argument("--owner", help="team that owns what is scanned")
    p.add_argument("--include-tests", action="store_true", help="count findings in test code")
    p.add_argument("--baseline", metavar="FILE", help="JSON report of an earlier scan")
    p.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity if s != Severity.INFO],
        metavar="SEVERITY",
        help="exit with status 1 on a (new) finding of this severity or worse",
    )
    live = p.add_argument_group("live endpoints and cloud (for a folder or repo)")
    live.add_argument(
        "--host",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="also check this live TLS endpoint (repeatable)",
    )
    live.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="check the hostnames found in the repo without asking",
    )
    live.add_argument(
        "--aws-profile",
        action="append",
        metavar="NAME",
        help="AWS profile to scan (repeatable: one per account, e.g. deployment and data)",
    )
    live.add_argument(
        "--aws-region", action="append", metavar="REGION", help="AWS region (repeatable)"
    )
    live.add_argument(
        "--gcp-project", action="append", metavar="ID", help="Google Cloud project (repeatable)"
    )
    live.add_argument(
        "--code-only",
        action="store_true",
        help="only the code and dependency scan: no endpoints, no cloud, no questions",
    )
    live.add_argument("--no-dns", action="store_true", help="skip the DNSSEC check")
    live.add_argument("--timeout", type=float, default=5.0, help="endpoint timeout in seconds")
    return p


def _main_simple(argv: list[str]) -> int:
    parser = _simple_parser()
    args = parser.parse_args(argv)
    code, tls, ssh = [], [], []
    try:
        for t in args.targets:
            kind, value = classify(t)
            if kind == "code":
                code.append(value)
            elif kind == "tls":
                tls.append(parse_target(value, 443))
            else:
                ssh.append(parse_target(value, 22))
        tls += [parse_target(h, 443) for h in args.host]
    except ValueError as exc:
        parser.error(str(exc))
    if not code:
        return _run_endpoints(args, tls, ssh)
    return _run_project(args, code, tls, ssh)


# --- the project scan: code + dependencies, then endpoints and cloud ----------------------


def _interactive() -> bool:
    return (
        sys.stdin.isatty()
        and sys.stderr.isatty()
        and not os.environ.get("CI")
        and not os.environ.get("SHORCHECK_NO_PROMPT")
    )


def _ask(question: str, default: str = "") -> str:
    sys.stderr.write(question)
    sys.stderr.flush()
    line = sys.stdin.readline()
    if not line:  # end of input
        sys.stderr.write("\n")
        return default
    return line.strip() or default


def _yes(question: str) -> bool:
    return _ask(f"{question} [Y/n] ", "y").lower() in ("y", "yes")


def _say(text: str) -> None:
    print(f"shorcheck: {text}", file=sys.stderr)


def _n(count: int, word: str, plural: str | None = None) -> str:
    return f"{count} {word if count == 1 else plural or word + 's'}"


def _discovered(result) -> dict:
    out: dict = {"hosts": [], "aws": [], "aws_regions": [], "gcp": [], "gcp_projects": []}
    for a in result.assets:
        d = a.properties.get("discovered") if a.type.value == "repository" else None
        for k, v in (d or {}).items():
            for x in v:
                if x not in out[k]:
                    out[k].append(x)
    return out


def _split_names(values: list[str]) -> list[str]:
    """``["a, b", "c"]`` -> ``["a", "b", "c"]`` (commas or spaces, order kept, no repeats)."""
    out: list[str] = []
    for v in values:
        for x in v.replace(",", " ").split():
            if x not in out:
                out.append(x)
    return out


def _ask_profiles() -> list[str]:
    """Ask for one or more AWS profiles; names not configured here are asked again."""
    from .aws import known_profiles

    known = known_profiles()
    for _ in range(3):
        answer = _ask(
            "AWS profile(s) to scan, read-only; several accounts separated by commas "
            "(Enter to skip): "
        )
        names = _split_names([answer])
        if not names:
            return []
        unknown = [n for n in names if known is not None and n not in known]
        if not unknown:
            return names
        _say(
            f"no AWS profile called {', '.join(unknown)} on this machine: "
            "'aws configure list-profiles' shows the names, 'aws configure sso' creates one"
        )
    return []


def _is_shorcheck_repo(source: str) -> bool:
    """True for a local checkout of shorcheck itself (a common slip: scanning the tool)."""
    import re as _re
    from pathlib import Path

    try:
        text = (Path(source) / "pyproject.toml").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return bool(_re.search(r'^name\s*=\s*"shorcheck"', text, _re.M))


def _run_project(args, sources: list[str], tls, ssh) -> int:
    from .project import merge

    for src in sources:
        if _is_shorcheck_repo(src):
            _say(
                f"note: {src} is shorcheck's own repository; its findings are its test "
                "fixtures and detection patterns. To scan your project, run shorcheck "
                "from that project's folder."
            )

    ask = _interactive() and not args.code_only
    started = None
    parts = []
    coverage: list[dict[str, str]] = []

    # 1. code and dependencies
    code = scan_code(sources, owner=args.owner, include_tests=args.include_tests)
    started = code.started_at
    errors = code.environment.get("errors") or {}
    for src, err in errors.items():
        print(f"could not scan {src}: {err}", file=sys.stderr)
    if errors and len(errors) == len(sources):
        return 2  # nothing was scanned: no report
    parts.append(code)
    repos = [a for a in code.assets if a.type.value == "repository"]
    files = sum(a.properties.get("files_scanned") or 0 for a in repos)
    deps = [a.properties.get("dependencies") or {} for a in repos]
    packages = sum(d.get("packages", 0) for d in deps)
    libs = sum(d.get("crypto_libraries", 0) for d in deps)
    code_findings = [f for f in code.findings if "-DEP-" not in f.rule_id]
    dep_findings = [f for f in code.findings if "-DEP-" in f.rule_id]
    coverage.append(
        {
            "check": "Code",
            "status": "done",
            "detail": f"{_n(files, 'file')} read, {_n(len(code_findings), 'finding')}",
        }
    )
    manifests = sum(len(d.get("manifests", [])) for d in deps)
    coverage.append(
        {
            "check": "Dependencies",
            "status": "done" if manifests else "skipped",
            "detail": (
                f"{_n(packages, 'package')} from {_n(manifests, 'manifest')}, "
                f"{_n(libs, 'crypto library', 'crypto libraries')}, "
                f"{_n(len(dep_findings), 'finding')}"
                if manifests
                else "no manifest or lockfile found"
            ),
        }
    )
    _say(
        f"code: {_n(len(code.findings), 'finding')} in {_n(files, 'file')} "
        f"({_n(packages, 'dependency', 'dependencies')})"
    )
    found = _discovered(code)

    # 2. live endpoints: hostnames given, plus those the repo serves (asked first)
    hosts = [h["host"] for h in found["hosts"]]
    known = {h for h, _ in tls}
    new_hosts = [h for h in hosts if h not in known]
    skipped_why = ""
    if new_hosts and args.code_only:
        skipped_why = "--code-only"
    elif new_hosts and (args.yes or ask):
        shown = ", ".join(new_hosts[:8]) + (
            f" and {len(new_hosts) - 8} more" if len(new_hosts) > 8 else ""
        )
        where = sorted({h["where"].rsplit(":", 1)[0] for h in found["hosts"]})[:3]
        if args.yes:
            tls += [parse_target(h, 443) for h in new_hosts]
        else:
            _say(f"this project serves {shown} (from {', '.join(where)})")
            if _yes("Check their live TLS now (one handshake each)?"):
                tls += [parse_target(h, 443) for h in new_hosts]
            else:
                skipped_why = "you chose not to"
    elif new_hosts:
        skipped_why = "not asked (no terminal): pass --yes or --host"
    if (tls or ssh) and not args.code_only:
        ep = scan(tls, ssh, dns=not args.no_dns, owner=args.owner, timeout=args.timeout)
        parts.append(ep)
        coverage.append(
            {
                "check": "Live endpoints",
                "status": "done",
                "detail": f"{len(tls) + len(ssh)} checked: "
                + ", ".join(h for h, _ in tls + ssh)[:200],
            }
        )
        _say(f"endpoints: {_n(len(ep.findings), 'finding')} on {_n(len(tls) + len(ssh), 'host')}")
    else:
        why = skipped_why or "no hostnames in the repo's deployment config: add --host NAME"
        if args.code_only:
            why = "--code-only"
        coverage.append({"check": "Live endpoints", "status": "skipped", "detail": why})

    # 3. AWS: one or more accounts (a project often has a deployment and a data account)
    profiles = _split_names(args.aws_profile or [])
    regions = args.aws_region or found["aws_regions"] or None
    why = ""
    if args.code_only:
        why = "--code-only"
    elif not profiles and found["aws"] and ask:
        _say(f"this project uses AWS ({', '.join(found['aws'][:3])})")
        profiles = _ask_profiles()
        if profiles:
            hint = ",".join(regions) if regions else "every enabled region"
            answer = _ask(f"Regions [{hint}]: ")
            if answer:
                regions = _split_names([answer])
        else:
            why = "no profile given"
    elif not profiles:
        why = (
            "not asked (no terminal): pass --aws-profile"
            if found["aws"]
            else "no sign of AWS in the repo: add --aws-profile NAME"
        )
    if profiles and not args.code_only:
        from .aws import scan_aws_accounts

        r = scan_aws_accounts(profiles, regions=regions, owner=args.owner)
        parts.append(r)
        where = ", ".join(regions) if regions else "every enabled region"
        accounts = r.environment.get("accounts") or [
            {
                "profile": profiles[0],
                "account": r.targets[0].removeprefix("aws://") if r.targets else "unknown",
                "findings": len(r.findings),
                **(
                    {"error": next(iter(r.environment["errors"].values()))}
                    if r.environment.get("errors")
                    else {}
                ),
            }
        ]
        for acc in accounts:
            label = "AWS" if len(profiles) == 1 else f"AWS · {acc['profile']}"
            acct = f" (account {acc['account']})" if acc["account"] != "unknown" else ""
            coverage.append(
                {
                    "check": label,
                    "status": "failed" if acc.get("error") else "done",
                    "detail": f"profile {acc['profile']}{acct}, {where}"
                    + (
                        f": {acc['error']}"[:300]
                        if acc.get("error")
                        else f", {_n(acc['findings'], 'finding')}"
                    ),
                }
            )
            _say(
                f"aws ({acc['profile']}): "
                + (
                    f"failed: {acc['error']}"[:200]
                    if acc.get("error")
                    else _n(acc["findings"], "finding")
                )
            )
    else:
        coverage.append({"check": "AWS", "status": "skipped", "detail": why})

    # 4. Google Cloud
    projects = args.gcp_project or []
    why = ""
    if args.code_only:
        why = "--code-only"
    elif not projects and found["gcp"] and ask:
        hint = (
            f" (named in the repo: {', '.join(found['gcp_projects'][:3])})"
            if found["gcp_projects"]
            else ""
        )
        _say(f"this project uses Google Cloud ({', '.join(found['gcp'][:3])})")
        answer = _ask(f"Google Cloud project ID to scan, read-only{hint} (Enter to skip): ")
        projects = [x.strip() for x in answer.replace(" ", ",").split(",") if x.strip()]
        if not projects:
            why = "no project given"
    elif not projects:
        why = (
            "not asked (no terminal): pass --gcp-project"
            if found["gcp"]
            else "no sign of Google Cloud in the repo: add --gcp-project ID"
        )
    if projects and not args.code_only:
        from .gcp import scan_gcp

        r = scan_gcp(projects, owner=args.owner)
        parts.append(r)
        failed = r.environment.get("errors")
        coverage.append(
            {
                "check": "Google Cloud",
                "status": "failed" if failed else "done",
                "detail": ", ".join(projects)
                + (
                    f": {next(iter(failed.values()))}"[:300]
                    if failed
                    else f", {_n(len(r.findings), 'finding')}"
                ),
            }
        )
        _say(
            f"gcp: {_n(len(r.findings), 'finding')}"
            + (" (scan failed, see report)" if failed else "")
        )
    else:
        coverage.append({"check": "Google Cloud", "status": "skipped", "detail": why})

    result = merge(parts, coverage, include_tests=args.include_tests, started_at=started)
    if args.baseline and not _apply_baseline(result, args.baseline):
        return 2
    counted = sum(
        1 for f in result.findings if args.include_tests or not f.properties.get("test_code")
    )
    summary = _n(len(result.findings), "finding")
    if counted != len(result.findings):
        summary += f" ({counted} outside test code)"
    names = [repo_name(src).rsplit("/", 1)[-1] for src in sources]
    if not _deliver(result, args, _many(names), summary, ("md", "html", "json", "sarif", "cbom")):
        return 2
    if args.fail_on and _failing(result.findings, args.fail_on, args.include_tests):
        return 1
    return 0


def _render(result, fmt: str) -> str:
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        from .project import part

        return render_sarif(part(result, "code") or result)
    if fmt == "cbom":
        return render_cbom(result)
    if fmt == "html":
        return render_html(result)
    return render_markdown(result)


def _apply_baseline(result, path: str) -> bool:
    try:
        b = compare(result, load_baseline(path))
    except BaselineError as exc:
        print(f"shorcheck: {exc}", file=sys.stderr)
        return False
    print(
        f"baseline {path}: {b['new']} new, {b['updated']} worse, {b['unchanged']} unchanged, "
        f"{len(b['fixed'])} fixed",
        file=sys.stderr,
    )
    return True


def _failing(findings, fail_on: str, include_tests: bool) -> bool:
    """Findings at ``fail_on`` or worse; with a baseline, only new or worse ones count."""
    limit = Severity(fail_on).rank
    failing = [
        f
        for f in findings
        if f.severity.rank <= limit
        and (include_tests or not f.properties.get("test_code"))
        and is_changed(f)
    ]
    if failing:
        new = " new or worse" if any("baseline_state" in f.properties for f in findings) else ""
        print(
            f"shorcheck: {len(failing)}{new} finding(s) at severity {fail_on} or worse",
            file=sys.stderr,
        )
    return bool(failing)


if __name__ == "__main__":
    raise SystemExit(main())
