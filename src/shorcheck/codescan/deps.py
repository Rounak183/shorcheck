"""Dependency scan: which cryptography libraries a repository pulls in.

Read from the manifests and lockfiles in the repository (never installed, never
resolved over the network):

    Python   requirements*.txt, pyproject.toml, Pipfile, Pipfile.lock, poetry.lock, uv.lock
    Node     package.json, package-lock.json, yarn.lock, pnpm-lock.yaml
    Go       go.mod
    JVM      pom.xml, build.gradle(.kts), gradle/libs.versions.toml
    Rust     Cargo.toml, Cargo.lock

Every crypto library found is an inventory entry (with what it offers). Findings
are made only for facts that hold whatever the version: a crypto library that is
no longer maintained or has been superseded (``HYG-DEP-001``), and a Go module
whose Go version predates hybrid post-quantum TLS by default (``PQC-DEP-TLS-001``).
This is not a vulnerability database: use your usual dependency scanner for CVEs.

The same manifests also tell whether the code talks to AWS or Google Cloud (their
SDKs); :func:`cloud_signals` reports that so the CLI can offer the cloud scans.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..model import Purpose, QuantumRisk
from .hits import DEP, DEP_TLS, Hit
from .redact import redact

# Lockfiles can be large; they are read up to this size (other files: 1 MB).
MAX_MANIFEST_BYTES = 20_000_000


@dataclass
class Dep:
    ecosystem: str  # pypi | npm | go | maven | cargo
    name: str  # normalised (PyPI: lower case, "-"); Maven: group:artifact
    version: str
    line: int
    snippet: str
    lockfile: bool  # True: from a lockfile (may be a transitive dependency)
    indirect: bool = False  # go.mod "// indirect"


# --- which files are manifests -----------------------------------------------------

_EXACT = {
    "pyproject.toml": "pyproject",
    "pipfile": "pipfile",
    "pipfile.lock": "pipfile-lock",
    "poetry.lock": "toml-lock",
    "uv.lock": "toml-lock",
    "pdm.lock": "toml-lock",
    "package.json": "package-json",
    "package-lock.json": "package-lock",
    "npm-shrinkwrap.json": "package-lock",
    "yarn.lock": "yarn-lock",
    "pnpm-lock.yaml": "pnpm-lock",
    "go.mod": "go-mod",
    "pom.xml": "pom",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
    "libs.versions.toml": "gradle",
    "cargo.toml": "cargo-toml",
    "cargo.lock": "cargo-lock",
}
_LOCKFILES = {"pipfile-lock", "toml-lock", "cargo-lock", "package-lock", "yarn-lock", "pnpm-lock"}
_ECOSYSTEM = {
    "requirements": "pypi",
    "pyproject": "pypi",
    "pipfile": "pypi",
    "pipfile-lock": "pypi",
    "package-json": "npm",
    "package-lock": "npm",
    "yarn-lock": "npm",
    "pnpm-lock": "npm",
    "go-mod": "go",
    "pom": "maven",
    "gradle": "maven",
    "cargo-toml": "cargo",
}


def manifest_kind(rel_path: str) -> str | None:
    p = PurePosixPath(rel_path)
    name = p.name.lower()
    if name in _EXACT:
        return _EXACT[name]
    if name.endswith(".txt") and (
        "requirements" in name or name == "constraints.txt" or p.parent.name == "requirements"
    ):
        return "requirements"
    return None


# --- what we know about crypto libraries --------------------------------------------


@dataclass(frozen=True)
class Lib:
    kind: str  # classical | pq | replace
    offers: str  # what it provides, in a few words
    why: str = ""  # for "replace": why and what to use instead


_C, _P, _R = "classical", "pq", "replace"
_JWT = "JWT/JOSE signing (RS256/ES256/EdDSA when configured)"

KNOWN: dict[tuple[str, str], Lib] = {
    # Python
    ("pypi", "cryptography"): Lib(_C, "RSA, ECDSA/ECDH, Ed25519/X25519, AES, X.509"),
    ("pypi", "pycryptodome"): Lib(_C, "RSA, ECC, AES"),
    ("pypi", "pycryptodomex"): Lib(_C, "RSA, ECC, AES"),
    ("pypi", "pyopenssl"): Lib(_C, "OpenSSL bindings: TLS, X.509, RSA/ECC keys"),
    ("pypi", "rsa"): Lib(_C, "pure-Python RSA"),
    ("pypi", "pynacl"): Lib(_C, "libsodium: X25519, Ed25519"),
    ("pypi", "paramiko"): Lib(_C, "SSH: RSA, ECDSA and Ed25519 keys, classical key exchange"),
    ("pypi", "asyncssh"): Lib(_C, "SSH client and server"),
    ("pypi", "pyjwt"): Lib(_C, _JWT),
    ("pypi", "python-jose"): Lib(_C, _JWT),
    ("pypi", "jwcrypto"): Lib(_C, _JWT),
    ("pypi", "authlib"): Lib(_C, _JWT),
    ("pypi", "josepy"): Lib(_C, _JWT),
    ("pypi", "m2crypto"): Lib(_C, "OpenSSL bindings: TLS, RSA/ECC"),
    ("pypi", "pgpy"): Lib(_C, "OpenPGP: RSA, ECC"),
    ("pypi", "python-gnupg"): Lib(_C, "OpenPGP via gpg"),
    ("pypi", "ecdsa"): Lib(
        _R,
        "pure-Python ECDSA",
        "its README says it was not designed with security in mind, and side-channel "
        "attacks (such as CVE-2024-23342) are out of scope for its maintainers; use "
        "cryptography instead",
    ),
    ("pypi", "pycrypto"): Lib(
        _R,
        "RSA, DSA, AES",
        "unmaintained since 2013, with known vulnerabilities (such as CVE-2013-7459); "
        "use pycryptodome or cryptography instead",
    ),
    ("pypi", "liboqs-python"): Lib(_P, "Open Quantum Safe: ML-KEM, ML-DSA and more"),
    ("pypi", "oqs"): Lib(_P, "Open Quantum Safe: ML-KEM, ML-DSA and more"),
    ("pypi", "pqcrypto"): Lib(_P, "post-quantum KEMs and signatures"),
    ("pypi", "kyber-py"): Lib(_P, "pure-Python ML-KEM (not constant time)"),
    ("pypi", "dilithium-py"): Lib(_P, "pure-Python ML-DSA (not constant time)"),
    # Node
    ("npm", "node-forge"): Lib(_C, "pure-JS TLS, RSA, X.509"),
    ("npm", "jsrsasign"): Lib(_C, "RSA, ECDSA, X.509, JWT"),
    ("npm", "elliptic"): Lib(_C, "ECDSA, ECDH, EdDSA"),
    ("npm", "node-rsa"): Lib(_C, "RSA"),
    ("npm", "tweetnacl"): Lib(_C, "X25519, Ed25519"),
    ("npm", "libsodium-wrappers"): Lib(_C, "libsodium: X25519, Ed25519"),
    ("npm", "@noble/curves"): Lib(_C, "ECDSA, ECDH, EdDSA"),
    ("npm", "@noble/ed25519"): Lib(_C, "Ed25519"),
    ("npm", "@noble/secp256k1"): Lib(_C, "secp256k1 ECDSA"),
    ("npm", "jose"): Lib(_C, _JWT),
    ("npm", "jsonwebtoken"): Lib(_C, _JWT),
    ("npm", "node-jose"): Lib(_C, _JWT),
    ("npm", "jwks-rsa"): Lib(_C, "RSA keys for JWT verification"),
    ("npm", "ssh2"): Lib(_C, "SSH client and server"),
    ("npm", "openpgp"): Lib(_C, "OpenPGP: RSA, ECC"),
    ("npm", "@peculiar/x509"): Lib(_C, "X.509 certificates"),
    ("npm", "pkijs"): Lib(_C, "X.509, CMS"),
    ("npm", "crypto-js"): Lib(
        _R,
        "AES, hashes, HMAC",
        "no longer maintained (its maintainer discontinued it in 2023); use the Web "
        "Crypto API or node:crypto instead",
    ),
    ("npm", "@noble/post-quantum"): Lib(_P, "ML-KEM, ML-DSA, SLH-DSA"),
    # Go (module paths, without a /vN suffix)
    ("go", "golang.org/x/crypto"): Lib(_C, "SSH, NaCl, extra curves and ciphers"),
    ("go", "github.com/golang-jwt/jwt"): Lib(_C, _JWT),
    ("go", "github.com/go-jose/go-jose"): Lib(_C, _JWT),
    ("go", "github.com/lestrrat-go/jwx"): Lib(_C, _JWT),
    ("go", "github.com/protonmail/go-crypto"): Lib(_C, "OpenPGP"),
    ("go", "github.com/dgrijalva/jwt-go"): Lib(
        _R,
        _JWT,
        "archived and unmaintained, with CVE-2020-26160 unfixed; use "
        "github.com/golang-jwt/jwt/v5 instead",
    ),
    ("go", "gopkg.in/square/go-jose.v2"): Lib(
        _R, _JWT, "deprecated: development moved to github.com/go-jose/go-jose"
    ),
    ("go", "github.com/square/go-jose"): Lib(
        _R, _JWT, "deprecated: development moved to github.com/go-jose/go-jose"
    ),
    ("go", "github.com/cloudflare/circl"): Lib(_P, "ML-KEM, ML-DSA, hybrid KEMs, curves"),
    ("go", "github.com/open-quantum-safe/liboqs-go"): Lib(_P, "Open Quantum Safe bindings"),
    # JVM (group:artifact)
    ("maven", "org.bouncycastle:bcprov-jdk18on"): Lib(
        _C, "BouncyCastle: RSA, ECC; recent releases also ML-KEM, ML-DSA"
    ),
    ("maven", "org.bouncycastle:bcprov-jdk15to18"): Lib(
        _C, "BouncyCastle: RSA, ECC; recent releases also ML-KEM, ML-DSA"
    ),
    ("maven", "org.bouncycastle:bcpkix-jdk18on"): Lib(_C, "BouncyCastle X.509, CMS"),
    ("maven", "org.bouncycastle:bcprov-jdk15on"): Lib(
        _R,
        "BouncyCastle: RSA, ECC",
        "no longer updated (the last release was 1.70, in 2021); BouncyCastle continues "
        "as org.bouncycastle:bcprov-jdk18on",
    ),
    ("maven", "org.bouncycastle:bcpkix-jdk15on"): Lib(
        _R,
        "BouncyCastle X.509, CMS",
        "no longer updated (the last release was 1.70, in 2021); BouncyCastle continues "
        "as org.bouncycastle:bcpkix-jdk18on",
    ),
    ("maven", "io.jsonwebtoken:jjwt"): Lib(_C, _JWT),
    ("maven", "io.jsonwebtoken:jjwt-api"): Lib(_C, _JWT),
    ("maven", "io.jsonwebtoken:jjwt-impl"): Lib(_C, _JWT),
    ("maven", "com.nimbusds:nimbus-jose-jwt"): Lib(_C, _JWT),
    ("maven", "com.auth0:java-jwt"): Lib(_C, _JWT),
    ("maven", "com.google.crypto.tink:tink"): Lib(_C, "Tink: AEAD, signatures, hybrid encryption"),
    ("maven", "org.apache.sshd:sshd-core"): Lib(_C, "SSH client and server"),
    ("maven", "com.github.mwiede:jsch"): Lib(_C, "SSH client"),
    ("maven", "org.conscrypt:conscrypt-openjdk-uber"): Lib(_C, "TLS provider (BoringSSL)"),
    ("maven", "com.jcraft:jsch"): Lib(
        _R,
        "SSH client",
        "no longer maintained (the last release was 0.1.55, in 2018) and limited to old "
        "algorithms; use the maintained fork com.github.mwiede:jsch",
    ),
    # Rust
    ("cargo", "rsa"): Lib(_C, "RSA"),
    ("cargo", "p256"): Lib(_C, "NIST P-256 ECDSA/ECDH"),
    ("cargo", "p384"): Lib(_C, "NIST P-384 ECDSA/ECDH"),
    ("cargo", "k256"): Lib(_C, "secp256k1"),
    ("cargo", "ed25519-dalek"): Lib(_C, "Ed25519"),
    ("cargo", "x25519-dalek"): Lib(_C, "X25519"),
    ("cargo", "ring"): Lib(_C, "RSA, ECDSA, Ed25519, X25519, AES-GCM"),
    ("cargo", "openssl"): Lib(_C, "OpenSSL bindings"),
    ("cargo", "rustls"): Lib(_C, "TLS"),
    ("cargo", "aws-lc-rs"): Lib(_C, "AWS-LC: classical and ML-KEM"),
    ("cargo", "jsonwebtoken"): Lib(_C, _JWT),
    ("cargo", "ml-kem"): Lib(_P, "ML-KEM"),
    ("cargo", "ml-dsa"): Lib(_P, "ML-DSA"),
    ("cargo", "pqcrypto"): Lib(_P, "post-quantum KEMs and signatures"),
    ("cargo", "oqs"): Lib(_P, "Open Quantum Safe bindings"),
}

# SDKs that mean "this code talks to AWS / Google Cloud".
_AWS_SDK = re.compile(
    r"^(boto3|botocore|aioboto3|aws-sdk|@aws-sdk/.+|github\.com/aws/aws-sdk-go(-v2)?(/.*)?"
    r"|software\.amazon\.awssdk:.+|com\.amazonaws:.+|aws-sdk-.+|aws-config)$"
)
_GCP_SDK = re.compile(
    r"^(google-cloud-.+|google-api-python-client|firebase-admin|@google-cloud/.+"
    r"|cloud\.google\.com/go(/.*)?|com\.google\.cloud:.+|google-cloud-[a-z-]+)$"
)


def _norm(ecosystem: str, name: str) -> str:
    name = name.strip().strip("\"'")
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "go":
        return re.sub(r"/v\d+$", "", name).lower() if "go-jose.v2" not in name else name
    return name.lower() if ecosystem == "npm" else name


# --- parsers -------------------------------------------------------------------------

_PY_REQ = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(?:([<>=!~]=?|===)\s*([^\s;,#]+))?"
)


def _lines(text: str):
    return enumerate(text.splitlines(), 1)


def _requirements(text: str) -> list[Dep]:
    out = []
    for n, raw in _lines(text):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = _PY_REQ.match(line)
        if m:
            version = m.group(4) if m.group(3) in ("==", "===") else ""
            out.append(Dep("pypi", _norm("pypi", m.group(1)), version or "", n, raw, False))
    return out


def _quoted_requirements(text: str, sections: tuple[str, ...]) -> list[Dep]:
    """PEP 621 dependency arrays and Poetry/Pipfile tables, line by line."""
    out = []
    section = ""
    in_array = False
    array_key = re.compile(r"[\w-]+\s*=\s*\[")
    for n, raw in _lines(text):
        line = re.sub(r"\s+#.*$", "", raw).strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and not in_array:
            section = line.strip("[] ").lower()
            continue
        body = None
        if in_array:
            body = line
        elif (section == "project" and re.match(r"dependencies\s*=\s*\[", line)) or (
            section in ("project.optional-dependencies", "dependency-groups")
            and array_key.match(line)
        ):
            in_array = True
            body = line.split("[", 1)[1]
        if body is not None:
            for q in re.findall(r"[\"']([A-Za-z0-9][^\"']*)[\"']", body):
                m = _PY_REQ.match(q)
                if m:
                    version = m.group(4) if m.group(3) in ("==", "===") else ""
                    out.append(Dep("pypi", _norm("pypi", m.group(1)), version, n, raw, False))
            if "]" in body:
                in_array = False
            continue
        if any(section == s for s in sections) or (
            section.startswith("tool.poetry.group.") and section.endswith(".dependencies")
        ):
            m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.*)", line)
            if m and m.group(1).lower() != "python":
                v = re.match(r"[\"']=?=?(\d[\w.]*)[\"']$", m.group(2))
                version = v.group(1) if v else ""
                out.append(Dep("pypi", _norm("pypi", m.group(1)), version, n, raw, False))
    return out


def _toml_lock(text: str, ecosystem: str) -> list[Dep]:
    out = []
    name = None
    name_line = 0
    for n, raw in _lines(text):
        line = raw.strip()
        if line == "[[package]]":
            name = None
        elif line.startswith("name = ") and name is None:
            name = line.split("=", 1)[1].strip().strip('"')
            name_line = n
        elif line.startswith("version = ") and name:
            version = line.split("=", 1)[1].strip().strip('"')
            out.append(
                Dep(
                    ecosystem, _norm(ecosystem, name), version, name_line, f"{name} {version}", True
                )
            )
            name = ""  # one version per package block
    return out


def _json_line(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _pipfile_lock(text: str) -> list[Dep]:
    data = json.loads(text)
    out = []
    for group in ("default", "develop"):
        for name, info in (data.get(group) or {}).items():
            version = str((info or {}).get("version", "")).lstrip("=")
            line = _json_line(text, f'"{name}"')
            out.append(Dep("pypi", _norm("pypi", name), version, line, f"{name} {version}", True))
    return out


def _package_json(text: str) -> list[Dep]:
    data = json.loads(text)
    out = []
    for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(group) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            line = _json_line(text, f'"{name}"')
            out.append(Dep("npm", _norm("npm", name), "", line, f'"{name}": "{spec}"', False))
    return out


def _package_lock(text: str) -> list[Dep]:
    data = json.loads(text)
    out = []
    seen = set()
    for path, info in (data.get("packages") or {}).items():
        if not path:
            continue
        name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
        version = str(info.get("version", ""))
        if (name, version) in seen:
            continue
        seen.add((name, version))
        out.append(
            Dep(
                "npm",
                _norm("npm", name),
                version,
                _json_line(text, f'"{path}"'),
                f"{name} {version}",
                True,
            )
        )
    if not data.get("packages"):  # lockfile v1

        def walk(deps: dict) -> None:
            for name, info in (deps or {}).items():
                version = str((info or {}).get("version", ""))
                if (name, version) not in seen:
                    seen.add((name, version))
                    line = _json_line(text, f'"{name}"')
                    out.append(
                        Dep("npm", _norm("npm", name), version, line, f"{name} {version}", True)
                    )
                walk((info or {}).get("dependencies") or {})

        walk(data.get("dependencies") or {})
    return out


def _yarn_lock(text: str) -> list[Dep]:
    out = []
    current = None
    for n, raw in _lines(text):
        if raw and not raw[0].isspace() and raw.rstrip().endswith(":") and not raw.startswith("#"):
            first = raw.split(",")[0].strip().strip('"')
            name = (
                first.rsplit("@", 1)[0]
                if not first.startswith("@")
                else "@" + first[1:].split("@", 1)[0]
            )
            current = (name, n)
        elif current and re.match(r"\s+version:?\s", raw):
            version = raw.split(None, 1)[1].strip().strip('"')
            out.append(
                Dep(
                    "npm",
                    _norm("npm", current[0]),
                    version,
                    current[1],
                    f"{current[0]} {version}",
                    True,
                )
            )
            current = None
    return out


def _pnpm_lock(text: str) -> list[Dep]:
    out = []
    seen = set()
    pat = re.compile(r"^\s{2}'?/?((?:@[^@/\s']+/)?[^@/\s'(]+)[@/](\d[^:'(\s]*)")
    for n, raw in _lines(text):
        m = pat.match(raw)
        if m and (m.group(1), m.group(2)) not in seen:
            seen.add((m.group(1), m.group(2)))
            out.append(
                Dep(
                    "npm",
                    _norm("npm", m.group(1)),
                    m.group(2),
                    n,
                    f"{m.group(1)} {m.group(2)}",
                    True,
                )
            )
    return out


def _go_mod(text: str) -> tuple[list[Dep], tuple[int, int, str] | None]:
    """Requirements, plus the Go version in effect: (minor, line, the line's text)."""
    out = []
    block = False
    go = None
    toolchain = None
    for n, raw in _lines(text):
        line = raw.split("//", 1)[0].strip()
        indirect = "// indirect" in raw
        m = re.match(r"go\s+1\.(\d+)", line)
        if m:
            go = (int(m.group(1)), n, raw)
        m = re.match(r"toolchain\s+go1\.(\d+)", line)
        if m:
            toolchain = (int(m.group(1)), n, raw)
        if line.startswith("require ("):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        body = line[len("require ") :] if line.startswith("require ") else (line if block else "")
        parts = body.split()
        if len(parts) >= 2:
            out.append(Dep("go", _norm("go", parts[0]), parts[1], n, raw, False, indirect))
    version = toolchain if toolchain and (not go or toolchain[0] > go[0]) else go
    return out, version


def _pom(text: str) -> list[Dep]:
    out = []
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        body = m.group(1)
        g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", body)
        a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", body)
        if not (g and a):
            continue
        v = re.search(r"<version>\s*([^<\s]+)\s*</version>", body)
        version = v.group(1) if v and "${" not in v.group(1) else ""
        line = text.count("\n", 0, m.start() + a.start()) + 1
        name = f"{g.group(1)}:{a.group(1)}"
        out.append(Dep("maven", name, version, line, a.group(0), False))
    return out


_GRADLE_COORD = re.compile(r"[\"']([\w.\-]+):([\w.\-]+)(?::([\w.\-+\[\]()]+))?[\"']")
_GRADLE_MAP = re.compile(
    r"group\s*[:=]\s*[\"']([\w.\-]+)[\"']\s*,\s*(?:name|module)\s*[:=]\s*[\"']([\w.\-]+)[\"']"
    r"(?:\s*,\s*version(?:\.ref)?\s*[:=]\s*[\"']([\w.\-+]+)[\"'])?"
)
_GRADLE_MODULE = re.compile(r"module\s*=\s*[\"']([\w.\-]+):([\w.\-]+)[\"']")


def _gradle(text: str) -> list[Dep]:
    out = []
    for n, raw in _lines(text):
        line = raw.split("//", 1)[0]
        for pat in (_GRADLE_COORD, _GRADLE_MAP, _GRADLE_MODULE):
            for m in pat.finditer(line):
                group, artifact = m.group(1), m.group(2)
                if "." not in group and pat is _GRADLE_COORD:
                    continue  # "key:value" strings that are not coordinates
                version = m.group(3) if pat is not _GRADLE_MODULE else ""
                out.append(Dep("maven", f"{group}:{artifact}", version or "", n, raw, False))
    return out


def _cargo_toml(text: str) -> list[Dep]:
    out = []
    section = ""
    for n, raw in _lines(text):
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line.strip("[] ")
            continue
        if not section.endswith("dependencies"):
            continue
        m = re.match(r"([A-Za-z0-9_-]+)\s*=", line)
        if m:
            out.append(Dep("cargo", m.group(1), "", n, raw, False))
    return out


def parse(kind: str, text: str) -> tuple[list[Dep], tuple[int, int, str] | None]:
    """Dependencies in one manifest, and (for go.mod) the Go version in effect."""
    go = None
    try:
        if kind == "requirements":
            deps = _requirements(text)
        elif kind == "pyproject":
            deps = _quoted_requirements(
                text, ("tool.poetry.dependencies", "tool.poetry.dev-dependencies")
            )
        elif kind == "pipfile":
            deps = _quoted_requirements(text, ("packages", "dev-packages"))
        elif kind == "pipfile-lock":
            deps = _pipfile_lock(text)
        elif kind == "package-json":
            deps = _package_json(text)
        elif kind == "package-lock":
            deps = _package_lock(text)
        elif kind == "yarn-lock":
            deps = _yarn_lock(text)
        elif kind == "pnpm-lock":
            deps = _pnpm_lock(text)
        elif kind == "go-mod":
            deps, go = _go_mod(text)
        elif kind == "pom":
            deps = _pom(text)
        elif kind == "gradle":
            deps = _gradle(text)
        elif kind == "cargo-toml":
            deps = _cargo_toml(text)
        elif kind == "cargo-lock":
            deps = _toml_lock(text, "cargo")
        else:  # toml-lock: poetry.lock / uv.lock / pdm.lock
            deps = _toml_lock(text, "pypi")
    except (ValueError, AttributeError, TypeError):  # malformed JSON and the like
        return [], None
    return deps, go


# --- hits ------------------------------------------------------------------------------

_ECO_LABEL = {"pypi": "PyPI", "npm": "npm", "go": "Go", "maven": "Maven", "cargo": "crates.io"}


def lookup(dep: Dep) -> Lib | None:
    lib = KNOWN.get((dep.ecosystem, dep.name))
    if lib is None and dep.ecosystem == "pypi":
        lib = KNOWN.get(("pypi", dep.name.replace("_", "-")))
    if lib is None and dep.ecosystem == "cargo" and dep.name.startswith("pqcrypto-"):
        lib = KNOWN[("cargo", "pqcrypto")]
    return lib


def dep_hit(dep: Dep, lib: Lib) -> Hit:
    version = f" {dep.version}" if dep.version else ""
    label = f"{dep.name}{version} ({_ECO_LABEL[dep.ecosystem]})"
    via = " (from the lockfile: may be pulled in by another dependency)" if dep.lockfile else ""
    if dep.indirect:
        via = " (indirect dependency)"
    if lib.kind == _R:
        return Hit(
            rule_id=DEP,
            algorithm=label,
            detector=f"dep:{dep.ecosystem}",
            line=dep.line,
            snippet=redact(dep.snippet),
            note=f"{dep.name}: {lib.why}{via}",
            transitive=dep.lockfile or dep.indirect,
        )
    risk = QuantumRisk.NONE if lib.kind == _P else QuantumRisk.MEDIUM
    note = f"crypto library: {lib.offers}{via}"
    if lib.kind == _C:
        note += "; the code scan shows where the code calls it"
    return Hit(
        rule_id=None,
        algorithm=label,
        detector=f"dep:{dep.ecosystem}",
        line=dep.line,
        snippet=redact(dep.snippet),
        note=note,
        purpose=Purpose.LIBRARY,
        quantum_risk=risk,
    )


def go_tls_hit(go: tuple[int, int, str]) -> Hit:
    minor, line, raw = go
    label = f"Go 1.{minor} crypto/tls"
    if minor >= 24:
        return Hit(
            rule_id=None,
            algorithm=label,
            detector="dep:go",
            line=line,
            snippet=redact(raw),
            note="Go 1.24+ offers hybrid X25519MLKEM768 by default (unless the code sets "
            "tls.Config.CurvePreferences)",
            purpose=Purpose.LIBRARY,
            quantum_risk=QuantumRisk.NONE,
        )
    extra = "; Go 1.23 offers only the pre-standard X25519Kyber768Draft00" if minor == 23 else ""
    return Hit(
        rule_id=DEP_TLS,
        algorithm=label,
        detector="dep:go",
        line=line,
        snippet=redact(raw),
        note=f"go.mod declares Go 1.{minor}: hybrid X25519MLKEM768 is on by default from "
        f"Go 1.24{extra}",
    )


def cloud_signals(deps: list[Dep]) -> dict[str, list[str]]:
    """``{"aws": [sdk, ...], "gcp": [...]}`` from the dependency names."""
    out: dict[str, list[str]] = {"aws": [], "gcp": []}
    for d in deps:
        if _AWS_SDK.match(d.name) and d.name not in out["aws"]:
            out["aws"].append(d.name)
        elif _GCP_SDK.match(d.name) and d.name not in out["gcp"]:
            out["gcp"].append(d.name)
    return out


def is_lockfile(kind: str) -> bool:
    return kind in _LOCKFILES


def ecosystem_of(kind: str, deps: list[Dep]) -> str:
    return deps[0].ecosystem if deps else _ECOSYSTEM.get(kind, "pypi")
