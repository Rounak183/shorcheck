"""Code scanner (M1.5): find cryptography in source code and configuration.

    shorcheck code ./my-service https://github.com/org/repo --owner payments

Pipeline, per repository:

    source.checkout   local folder, or shallow clone of a public git URL
    source.walk       text files, skipping vendored/generated folders
    detectors         hits (file, line, algorithm, redacted snippet)
    to_inventory      Asset per file -> CryptoUse per hit -> Evidence
    findings          one Finding per (rule, file), evidence = the lines

The result is the same :class:`~shorcheck.model.ScanResult` the endpoint scan
produces, so the JSON output and the data model stay one thing.
"""

from __future__ import annotations

import platform
import time
from collections import defaultdict
from pathlib import Path

from .. import __version__
from ..model import (
    Asset,
    AssetType,
    CryptoUse,
    Evidence,
    Finding,
    Owner,
    OwnerKind,
    Purpose,
    ScanResult,
    Severity,
    utc_now,
)
from . import deps as depscan
from . import regex_detectors as rx
from .discover import Discovery, discover_file
from .hits import DEP, DEP_TLS, HASH, KEX, PQ, S3_TLS, SECRET, Hit
from .python_detector import detect_python
from .rules import CODE_RULES
from .source import (
    WalkStats,
    checkout,
    codeowners_for,
    commit_sha,
    is_git_url,
    load_codeowners,
    path_in_repo,
    repo_name,
    walk,
)

LIMITATIONS = [
    "Pattern-based: detectors look for known API calls, imports and config keys with a "
    "literal algorithm. Algorithms chosen at runtime (from variables, config or user "
    "input) are not seen.",
    "No data-flow analysis: a finding shows that the code can use an algorithm, not "
    "that a given request path does, nor what the key protects.",
    "A crypto library's own implementation (for example the RSA module inside a JWT "
    "library) is not the same as an application using RSA: in library repos most "
    "findings describe what the library offers, not what anyone deploys.",
    "Test, example and documentation code is tagged by its path; test findings are "
    "left out of the summary counts unless --include-tests is given.",
    "Python is parsed with ast (precise); JavaScript/TypeScript, Go, Java, Kotlin, "
    "Scala and configuration files are matched line by line with regular expressions "
    "(less precise). Other languages (C#, PHP, Ruby, Swift, C/C++, Rust) only get the "
    "generic checks: committed private keys, database TLS settings and server config.",
    "Dependencies are read from manifests and lockfiles (Python, Node, Go, Maven/Gradle, "
    "Rust; not Ruby, PHP or .NET): crypto libraries are listed, and flagged only when "
    "unmaintained or superseded. This is not a CVE scan. Vendored folders and "
    "node_modules are skipped, and nothing from the repository is executed or installed.",
]


def detect_file(rel_path: str, text: str, language: str) -> tuple[list[Hit], str | None]:
    """All hits in one file, plus a parse error message if the file could not be parsed."""
    hits: list[Hit] = []
    error = None
    if language == "python":
        try:
            hits += detect_python(text, rel_path)
        except (SyntaxError, ValueError, RecursionError) as exc:
            error = f"{type(exc).__name__}: {exc}"
    elif language == "javascript":
        hits += rx.detect_js(text)
    elif language == "go":
        hits += rx.detect_go(text)
    elif language in ("java", "kotlin", "scala"):
        hits += rx.detect_jvm(text)
    else:
        kind = rx.config_kind(rel_path, text)
        if kind == "ssh":
            hits += rx.detect_sshd(text)
        elif kind == "terraform":
            hits += rx.detect_terraform(text)
        elif kind == "nginx":
            hits += rx.detect_nginx(text)
        elif kind == "jvm":
            hits += rx.detect_jvm_config(text)
    # Every text file: committed private keys and database URLs.
    hits += rx.detect_private_keys(text)
    hits += rx.detect_db_urls(text)
    return hits, error


def default_owner(name: str, team: str | None) -> Owner:
    if team:
        return Owner(OwnerKind.TEAM, team)
    return Owner(
        OwnerKind.UNKNOWN,
        f"maintainers of {name}",
        "not attributed: pass --owner, or add a CODEOWNERS file to the repository",
    )


def scan_repository(source: str, owner: str | None = None) -> tuple[list[Asset], list[Finding]]:
    """Scan one local folder or git URL; return its assets and findings."""
    t0 = time.monotonic()
    name = repo_name(source)
    repo_owner = default_owner(name, owner)
    stats = WalkStats()
    parse_errors: list[str] = []
    with checkout(source) as root:
        sha = commit_sha(root)
        codeowners = [] if owner else load_codeowners(root)
        repo = Asset(
            id=f"repo:{name}",
            type=AssetType.REPOSITORY,
            name=name,
            owner=repo_owner,
            properties={
                "source": source,
                "commit": sha,
                "git_url": is_git_url(source),
                # Where this folder sits inside its git repository, for SARIF paths.
                "path_in_repo": "" if is_git_url(source) else path_in_repo(root),
            },
        )
        files: list[Asset] = []
        findings: list[Finding] = []
        discovery = Discovery()
        manifests: list[tuple] = []  # handled after the walk: dependencies are de-duplicated
        terraform: list[tuple] = []  # likewise: a bucket policy may be in another file
        secure_transport = False

        def owner_of(rel: str) -> Owner:
            co = codeowners_for(rel, codeowners) if codeowners else []
            return Owner(OwnerKind.TEAM, ", ".join(co), "from CODEOWNERS") if co else repo_owner

        for f in walk(root, stats):
            hits, err = detect_file(f.rel_path, f.text, f.language)
            if err:
                parse_errors.append(f"{f.rel_path}: {err}")
            mkind = depscan.manifest_kind(f.rel_path)
            if mkind:
                found, go = depscan.parse(mkind, f.text)
                manifests.append((f.rel_path, f.kind, mkind, found, go, hits))
                continue
            if f.kind == "production":
                discovery.merge(discover_file(f.rel_path, f.text))
                if "aws:securetransport" in f.text.lower():
                    secure_transport = True
            if f.rel_path.endswith(".tf"):
                buckets = rx.tf_s3_buckets(f.text) if f.kind == "production" else []
                terraform.append((f.rel_path, f.kind, hits, buckets))
                continue  # after the walk: the S3 check needs every file
            if not hits:
                continue
            asset, file_findings = to_inventory(
                name, source, sha, f.rel_path, f.kind, hits, owner_of(f.rel_path)
            )
            files.append(asset)
            findings += file_findings
        for rel, kind, hits, buckets in terraform:
            if buckets and not secure_transport:
                hits = hits + [
                    Hit(
                        S3_TLS,
                        f"aws_s3_bucket.{name}",
                        "tf:aws_s3_bucket",
                        line,
                        rx.redact(text),
                        "no aws:SecureTransport deny in the repository",
                    )
                    for line, name, text in buckets
                ]
            if hits:
                asset, file_findings = to_inventory(
                    name, source, sha, rel, kind, hits, owner_of(rel)
                )
                files.append(asset)
                findings += file_findings
        dep_summary = _dependencies(manifests, discovery)
        for rel, kind, hits in dep_summary.pop("_hits"):
            asset, file_findings = to_inventory(name, source, sha, rel, kind, hits, owner_of(rel))
            files.append(asset)
            findings += file_findings
    repo.properties.update(
        dependencies=dep_summary,
        discovered=discovery.as_dict(),
        files_scanned=stats.files_scanned,
        files_by_language=stats.by_language,
        skipped={
            "vendored_or_generated_dirs": stats.skipped_dirs,
            "larger_than_1mb": stats.skipped_large,
            "binary": stats.skipped_binary,
            "minified": stats.skipped_minified,
            "shorcheck_reports": stats.skipped_reports,
        },
        parse_errors=parse_errors[:50],
        parse_error_count=len(parse_errors),
        scan_seconds=round(time.monotonic() - t0, 2),
    )
    repo.evidence.append(
        Evidence(
            method="code-walk",
            target=source,
            timestamp=utc_now(),
            result={"status": "ok", "commit": sha, "files_scanned": stats.files_scanned},
            command=(f"git clone --depth 1 {source}" if is_git_url(source) else f"ls -R {source}"),
        )
    )
    return [repo, *files], findings


def _dependencies(manifests: list[tuple], discovery: Discovery) -> dict:
    """Turn the manifests into hits, one entry per (ecosystem, package).

    A package declared in a manifest is reported there; one only in a lockfile is
    reported in the lockfile (it may be transitive). Production manifests win over
    test and example ones. Cloud SDKs among the dependencies go into ``discovery``.
    """
    order = {"production": 0, "example": 1, "test": 2}
    manifests = sorted(
        manifests, key=lambda m: (order.get(m[1], 3), depscan.is_lockfile(m[2]), m[0])
    )
    chosen: dict[tuple[str, str], tuple[str, depscan.Dep]] = {}
    versions: dict[tuple[str, str], str] = {}
    for rel, _kind, _mkind, found, _go, _hits in manifests:
        for d in found:
            key = (d.ecosystem, d.name)
            if d.version:
                versions.setdefault(key, d.version)
            chosen.setdefault(key, (rel, d))
    per_file: dict[str, list[Hit]] = {}
    libraries = 0
    for key, (rel, d) in chosen.items():
        lib = depscan.lookup(d)
        if lib is None:
            continue
        if not d.version and versions.get(key):
            d.version = versions[key]
        libraries += 1
        per_file.setdefault(rel, []).append(depscan.dep_hit(d, lib))
    production = [
        d for rel, kind, _m, found, _g, _h in manifests if kind == "production" for d in found
    ]
    signals = depscan.cloud_signals(production)
    for cloud in ("aws", "gcp"):
        for sdk in signals[cloud][:3]:
            entry = f"{sdk} (dependency)"
            if entry not in getattr(discovery, cloud):
                getattr(discovery, cloud).append(entry)
    out_hits = []
    for rel, kind, _mkind, _found, go, hits in manifests:
        extra = list(hits) + per_file.get(rel, [])
        if go and kind == "production":
            extra.append(depscan.go_tls_hit(go))
        if extra:
            out_hits.append((rel, kind, extra))
    return {
        "manifests": [m[0] for m in manifests][:100],
        "packages": len(chosen),
        "crypto_libraries": libraries,
        "_hits": out_hits,
    }


def to_inventory(
    repo: str,
    source: str,
    sha: str | None,
    rel_path: str,
    kind: str,
    hits: list[Hit],
    owner: Owner,
) -> tuple[Asset, list[Finding]]:
    """One asset for the file, one CryptoUse per hit, one Finding per (rule, file, non-security)."""
    ts = utc_now()
    asset = Asset(
        id=f"file:{repo}/{rel_path}",
        type=AssetType.SOURCE_FILE,
        name=f"{repo}/{rel_path}",
        owner=owner,
        properties={"repo": repo, "path": rel_path, "code_kind": kind, "commit": sha},
    )
    groups: dict[tuple[str, bool], list[tuple[Hit, Evidence]]] = defaultdict(list)
    for h in hits:
        ev = Evidence(
            method=h.detector,
            target=f"{repo}:{rel_path}:{h.line}",
            timestamp=ts,
            result={
                "status": "match",
                "repo": repo,
                "commit": sha,
                "file": rel_path,
                "line": h.line,
                "snippet": h.snippet,
                "algorithm": h.algorithm,
                "detector": h.detector,
                "code_kind": kind,
                **({"note": h.note} if h.note else {}),
                **({"likely_non_security": True} if h.non_security else {}),
            },
            command=_reproduce(source, sha, rel_path, h.line),
        )
        asset.crypto_uses.append(
            CryptoUse(
                algorithm=h.algorithm,
                purpose=h.get_purpose(),
                protocol="source code",
                parameters={"line": h.line, "detector": h.detector},
                quantum_risk=h.get_quantum_risk(),
                evidence=[ev],
            )
        )
        if h.rule_id:
            groups[(h.rule_id, h.non_security)].append((h, ev))

    findings = []
    for (rule_id, non_security), items in groups.items():
        r = CODE_RULES[rule_id]
        algos = ", ".join(dict.fromkeys(h.algorithm for h, _ in items))
        severity = r.severity
        description = r.description
        if rule_id == HASH and non_security:
            # Still listed, but most likely harmless (cache keys, checksums, ...).
            severity = Severity.LOW
            notes = "; ".join(dict.fromkeys(h.note for h, _ in items if h.note))
            description += f" Here it is likely a non-security use ({notes})."
        possible_hybrid = False
        if rule_id == KEX and any(
            h.rule_id == PQ and h.get_purpose() == Purpose.KEY_EXCHANGE for h in hits
        ):
            # X25519 next to ML-KEM in one file is usually a hybrid key exchange,
            # which is quantum-safe as long as either half holds.
            possible_hybrid = True
            severity = Severity.LOW
            description += (
                " The same file also uses a post-quantum KEM, so this is probably the "
                "classical half of a hybrid key exchange; check that no classical-only "
                "path remains."
            )
        if rule_id in (DEP, DEP_TLS):
            notes = "; ".join(dict.fromkeys(h.note for h, _ in items if h.note))
            description += f" Here: {notes}."
            if all(h.transitive for h, _ in items):
                severity = Severity.LOW
        if rule_id == SECRET and kind == "example":
            severity = Severity.LOW
            description += (
                " It is in documentation or example code, so it is probably a published "
                "sample key; make sure it is not used anywhere real."
            )
        quantum = r.quantum_risk
        if rule_id == SECRET:
            quantum = max((h.get_quantum_risk() for h, _ in items), key=_risk_rank)
        # One line can match several algorithms (algorithms=["RS256", "ES256", ...]);
        # the title lists them all, so keep one evidence row per line and method.
        seen: set[tuple[int, str]] = set()
        unique = []
        for h, ev in items:
            if (h.line, ev.method) not in seen:
                seen.add((h.line, ev.method))
                unique.append((h, ev))
        findings.append(
            Finding(
                rule_id=rule_id,
                title=r.title.format(algos=algos),
                severity=severity,
                quantum_risk=quantum,
                asset_id=asset.id,
                owner=owner,
                description=description,
                recommendation=r.recommendation,
                evidence=[ev for _, ev in unique],
                properties={
                    "repo": repo,
                    "path": rel_path,
                    "lines": list(dict.fromkeys(h.line for h, _ in unique)),
                    "code_kind": kind,
                    "test_code": kind == "test",
                    "likely_non_security": non_security,
                    "possible_hybrid": possible_hybrid,
                },
            )
        )
    return asset, findings


def _risk_rank(r) -> int:
    return ["none", "low", "medium", "high"].index(r.value)


def _reproduce(source: str, sha: str | None, rel_path: str, line: int) -> str:
    if is_git_url(source) and sha:
        return f"git clone {source} r && git -C r show {sha}:{rel_path} | sed -n '{line}p'"
    return f"sed -n '{line}p' {Path(source) / rel_path}"


def scan_code(
    sources: list[str], *, owner: str | None = None, include_tests: bool = False
) -> ScanResult:
    started = utc_now()
    assets: list[Asset] = []
    findings: list[Finding] = []
    errors: dict[str, str] = {}
    for src in sources:
        try:
            a, f = scan_repository(src, owner)
        except Exception as exc:  # one bad repo must not stop the others
            errors[src] = f"{type(exc).__name__}: {exc}"
            continue
        assets += a
        findings += f
    findings.sort(
        key=lambda f: (
            f.properties.get("test_code", False),
            f.severity.rank,
            -_risk_rank(f.quantum_risk),
            f.asset_id,
            f.rule_id,
        )
    )
    return ScanResult(
        tool="shorcheck",
        version=__version__,
        started_at=started,
        finished_at=utc_now(),
        targets=sources,
        environment={
            "scan_type": "code",
            "include_tests": include_tests,
            "python": platform.python_version(),
            "limitations": LIMITATIONS,
            **({"errors": errors} if errors else {}),
        },
        assets=assets,
        findings=findings,
    )
