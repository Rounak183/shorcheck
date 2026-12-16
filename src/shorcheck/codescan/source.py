"""Find the files to scan: local folders and shallow clones of public git URLs.

Read-only by design: we read files as text and never import, build or execute
anything from the scanned repository, and never install its dependencies.
A git URL is cloned with ``--depth 1`` into a temporary folder that is deleted
afterwards; git hooks are not part of a clone, LFS downloads and submodules are
switched off.
"""

from __future__ import annotations

import contextlib
import fnmatch
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .deps import MAX_MANIFEST_BYTES, manifest_kind

MAX_FILE_BYTES = 1_000_000  # bigger files are almost always generated or data

# Folders that hold third-party or generated code. Findings there belong to
# someone else (or to a build step), not to this repository.
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
    "dist",
    "build",
    "vendor",
    "target",  # Maven / sbt build output
    ".gradle",
    "third_party",
    "third-party",
    "thirdparty",
    "external",
    ".next",
    ".nuxt",
    "coverage",
    ".terraform",
    ".eggs",
}

# Path parts that mark test code. Findings there are tagged ``test`` and left
# out of the summary counts unless --include-tests is given.
TEST_DIRS = {
    "test",
    "tests",
    "testing",
    "__tests__",
    "__mocks__",
    "spec",
    "specs",
    "testdata",
    "test_data",
    "fixtures",
    "e2e",
    "conformance",
    "test-d",  # TypeScript type tests (tsd)
}
_TEST_FILE = re.compile(
    r"(^test_.*\.py$|_test\.py$|^tests?\.py$|^conftest\.py$|_test\.go$"
    r"|\.(test|spec)\.[cm]?[jt]sx?$|^fixtures?\.[\w.]+$|_fixtures?\.[\w.]+$"
    r"|(?<=[a-z0-9])(Tests?|IT)\.(java|kt|scala)$|(?<=[a-z0-9])Spec\.(groovy|scala)$)"
)


def _is_test_dir(d: str) -> bool:
    """``tests``, ``testutil``, ``unittests``, ``tagtest``... but not ``latest`` or ``contest``."""
    if d in TEST_DIRS or d.startswith("test"):
        return True
    return d.endswith(("test", "tests", "testing")) and d not in ("latest", "contest", "attest")


# Path parts that mark examples and documentation: still counted, but labelled,
# because "example shows how to use RSA" is not the same as "our service uses RSA".
EXAMPLE_DIRS = {
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "demos",
    "docs",
    "doc",
    "cookbook",
    "tutorial",
    "tutorials",
}
DOC_SUFFIXES = {".md", ".rst", ".txt", ".adoc"}

PY = {".py"}
JS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
GO = {".go"}
JAVA = {".java"}
KOTLIN = {".kt", ".kts"}
SCALA = {".scala", ".sc"}
# Everything else that is text is still read by the generic detectors
# (committed private keys, database URLs) and by the config detectors.


def code_kind(rel_path: str) -> str:
    """``test``, ``example`` or ``production`` for a path relative to the repo root."""
    parts = rel_path.replace("\\", "/").split("/")
    dirs = [p.lower() for p in parts[:-1]]
    name = parts[-1]
    if any(_is_test_dir(d) for d in dirs) or _TEST_FILE.search(name):
        return "test"
    doc = Path(name).suffix.lower() in DOC_SUFFIXES and manifest_kind(rel_path) is None
    if any(d in EXAMPLE_DIRS for d in dirs) or doc:
        return "example"
    return "production"


def language(rel_path: str) -> str:
    suffix = Path(rel_path).suffix.lower()
    if suffix in PY:
        return "python"
    if suffix in JS:
        return "javascript"
    if suffix in GO:
        return "go"
    if suffix in JAVA:
        return "java"
    if suffix in KOTLIN:
        return "kotlin"
    if suffix in SCALA:
        return "scala"
    return "other"


def is_minified(rel_path: str, text: str) -> bool:
    name = rel_path.lower()
    if name.endswith((".min.js", ".min.css", "-min.js", ".bundle.js", ".map")):
        return True
    # Generated bundles have very long lines; hand-written code rarely does.
    lines = text.count("\n") + 1
    return len(text) / lines > 400


@dataclass
class SourceFile:
    rel_path: str
    text: str
    kind: str  # production | test | example
    language: str  # python | javascript | go | other


@dataclass
class WalkStats:
    files_scanned: int = 0
    skipped_dirs: int = 0
    skipped_large: int = 0
    skipped_binary: int = 0
    skipped_minified: int = 0
    skipped_reports: int = 0
    by_language: dict[str, int] = field(default_factory=dict)


def _is_worktree(parent: Path, name: str) -> bool:
    """A second checkout of the same repository inside it: skip, or every file counts twice.

    ``.claude/worktrees/`` holds Claude Code's working copies; more generally any
    sub-folder whose ``.git`` is a file pointing into ``.../worktrees/`` is a
    ``git worktree`` checkout.
    """
    if name == "worktrees" and parent.name == ".claude":
        return True
    marker = parent / name / ".git"
    try:
        if marker.is_file() and not marker.is_symlink():
            head = marker.read_text(encoding="utf-8", errors="replace")[:500]
            return head.startswith("gitdir:") and "/worktrees/" in head.replace("\\", "/")
    except OSError:
        return False
    return False


def is_own_report(rel_path: str, text: str) -> bool:
    """A report shorcheck wrote (saved next to the code by ``shorcheck .``): not code.

    Its redacted snippets would otherwise be matched again on the next scan.
    """
    name = rel_path.rsplit("/", 1)[-1].lower()
    head = text[:3000]
    if name.endswith((".html", ".htm")):
        return 'id="shorcheck-data"' in text
    if name.endswith(".md"):
        return head.startswith("# shorcheck")
    if name.endswith((".json", ".sarif")):
        return '"tool": "shorcheck"' in head or (
            '"shorcheck"' in head and ("sarif" in head or "CycloneDX" in head)
        )
    return False


def walk(root: Path, stats: WalkStats) -> Iterator[SourceFile]:
    """Yield every text file under ``root`` worth scanning. Symlinks are not followed."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for d in dirnames:
            if d in SKIP_DIRS or d.endswith(".egg-info") or _is_worktree(Path(dirpath), d):
                stats.skipped_dirs += 1
            else:
                keep.append(d)
        dirnames[:] = sorted(keep)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            manifest = manifest_kind(rel) is not None
            try:
                if path.stat().st_size > (MAX_MANIFEST_BYTES if manifest else MAX_FILE_BYTES):
                    stats.skipped_large += 1
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:8192]:
                stats.skipped_binary += 1
                continue
            text = data.decode("utf-8", errors="replace")
            if is_own_report(rel, text):
                stats.skipped_reports += 1
                continue
            if not manifest and is_minified(rel, text):
                stats.skipped_minified += 1
                continue
            lang = language(rel)
            stats.files_scanned += 1
            stats.by_language[lang] = stats.by_language.get(lang, 0) + 1
            yield SourceFile(rel, text, code_kind(rel), lang)


# --- where the code comes from ---------------------------------------------------


def is_git_url(text: str) -> bool:
    return text.startswith("https://")


def repo_name(source: str) -> str:
    """``https://github.com/org/repo.git`` -> ``org/repo``; a folder -> its name."""
    if is_git_url(source):
        path = source.split("://", 1)[1].split("/", 1)[-1]
        return path.removesuffix("/").removesuffix(".git")
    return Path(source).resolve().name


def _git(*args: str, cwd: Path | None = None, timeout: int = 600) -> str:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
    out = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return out.stdout.strip()


def commit_sha(root: Path) -> str | None:
    """HEAD commit of a git checkout, or None (plain folder, or git not installed)."""
    if not (root / ".git").exists():
        return None
    try:
        return _git("rev-parse", "HEAD", cwd=root, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None


def path_in_repo(root: Path) -> str:
    """Path of ``root`` inside its git repository (``"services/api/"``), or ``""``."""
    try:
        return _git("rev-parse", "--show-prefix", cwd=root, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""


@contextlib.contextmanager
def checkout(source: str) -> Iterator[Path]:
    """Yield a local folder for ``source``; clone (and later delete) git URLs."""
    if not is_git_url(source):
        root = Path(source).expanduser().resolve()
        if not root.is_dir():
            raise ValueError(f"not a directory: {source}")
        yield root
        return
    tmp = Path(tempfile.mkdtemp(prefix="shorcheck-"))
    try:
        _git(
            "-c",
            "protocol.file.allow=never",  # no local-file submodule tricks
            "clone",
            "--depth",
            "1",
            "--quiet",
            "--no-recurse-submodules",
            "--",
            source,
            str(tmp / "repo"),
        )
        yield tmp / "repo"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --- CODEOWNERS: who owns a file ------------------------------------------------


def load_codeowners(root: Path) -> list[tuple[str, list[str]]]:
    """Read CODEOWNERS (GitHub/GitLab locations). Returns (pattern, owners) in file order."""
    for rel in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS"):
        path = root / rel
        if path.is_file():
            rules = []
            for raw in path.read_text(errors="replace").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith("["):  # GitLab [Section] headers
                    continue
                pattern, *owners = line.split()
                if owners:
                    rules.append((pattern, owners))
            return rules
    return []


def codeowners_for(rel_path: str, rules: list[tuple[str, list[str]]]) -> list[str]:
    """Owners of ``rel_path``: the *last* matching CODEOWNERS line wins (GitHub semantics).

    The matching is a simplified version of gitignore patterns, good for the
    common forms (``*``, ``*.js``, ``/docs/``, ``src/api/**``).
    """
    owners: list[str] = []
    for pattern, who in rules:
        if _co_match(pattern, rel_path):
            owners = who
    return owners


def _co_match(pattern: str, path: str) -> bool:
    anchored = pattern.startswith("/") or "/" in pattern.rstrip("/")
    p = pattern.strip("/")
    if pattern.endswith("/"):
        p += "/**"
    p = p.replace("**", "\0")
    candidates = [path] if anchored else [path, *_suffixes(path)]
    for cand in candidates:
        parts = [cand]
        # A pattern that names a folder also covers everything below it.
        segs = cand.split("/")
        parts += ["/".join(segs[:i]) for i in range(1, len(segs))]
        for c in parts:
            if fnmatch.fnmatchcase(c, p.replace("\0", "*")):
                return True
    return False


def _suffixes(path: str) -> list[str]:
    segs = path.split("/")
    return ["/".join(segs[i:]) for i in range(1, len(segs))]
