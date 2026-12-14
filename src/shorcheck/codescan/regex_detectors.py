"""Line-based detectors for JavaScript/TypeScript, Go, config files, committed keys
and database URLs.

These use regular expressions, which is less exact than a syntax tree: they see
text, not meaning. To keep false positives down each pattern is anchored on an
API name plus a literal algorithm argument (``createHash('md5')``, not just
``md5``), comment lines are skipped, and every hit keeps its file:line so a
person can check it.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import PurePosixPath

from ..model import Purpose, QuantumRisk
from .hits import CIPHER, DB, HASH, JWT, KEX, PQ, SECRET, SIG, TLS, Hit
from .redact import redact


def _is_comment(line: str, markers: tuple[str, ...]) -> bool:
    return line.lstrip().startswith(markers)


def _scan(
    text: str,
    patterns: list[tuple[re.Pattern[str], str, Callable[[re.Match[str]], tuple | None]]],
    comment: tuple[str, ...],
) -> list[Hit]:
    """Run ``patterns`` over each non-comment line.

    Each pattern comes with a detector id and a function that turns the match
    into ``(rule, algorithm, note)`` or ``(rule, algorithm, note, extra_kwargs)``,
    or ``None`` to ignore the match.
    """
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        if _is_comment(line, comment):
            continue
        for pattern, detector, decide in patterns:
            for m in pattern.finditer(line):
                out = decide(m)
                if not out:
                    continue
                rule, algo, note, *extra = out
                hits.append(
                    Hit(rule, algo, detector, no, redact(line), note, **(extra[0] if extra else {}))
                )
    return _dedupe(hits)


def _dedupe(hits: list[Hit]) -> list[Hit]:
    seen, out = set(), []
    for h in hits:
        key = (h.rule_id, h.algorithm.removeprefix("JWT ").split(" ")[0], h.line)
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


# --- JWT algorithm names (shared by JS and config) ------------------------------


def jwt_alg(alg: str) -> tuple | None:
    if alg.lower() == "none":
        return JWT, 'JWT alg "none" (unsigned)', ""
    if re.fullmatch(r"(RS|PS)\d{3}", alg):
        return SIG, f"JWT {alg} (RSA signature)", ""
    if re.fullmatch(r"ES\d{3}K?", alg):
        return SIG, f"JWT {alg} (ECDSA signature)", ""
    if alg in ("EdDSA", "Ed25519", "Ed448"):
        return SIG, f"JWT {alg} signature", ""
    if alg.startswith("ECDH-ES"):
        return KEX, f"JWE {alg} (ECDH key agreement)", ""
    if alg.startswith("RSA-OAEP") or alg == "RSA1_5":
        return KEX, f"JWE {alg} (RSA key transport)", ""
    if re.fullmatch(r"HS\d{3}", alg):
        return (
            None,
            f"JWT {alg} (HMAC)",
            "symmetric",
            {"purpose": Purpose.SYMMETRIC, "quantum_risk": QuantumRisk.LOW},
        )
    if re.fullmatch(r"ML-DSA-\d+", alg):
        return PQ, f"JWT {alg}", "post-quantum signature", {"purpose": Purpose.SIGNATURE}
    return None


# --- JavaScript / TypeScript ----------------------------------------------------

_KEYGEN_TYPES = {
    "rsa": (SIG, "RSA"),
    "rsa-pss": (SIG, "RSA-PSS"),
    "dsa": (SIG, "DSA"),
    "ec": (SIG, "EC key (ECDSA or ECDH)"),
    "ed25519": (SIG, "Ed25519"),
    "ed448": (SIG, "Ed448"),
    "dh": (KEX, "DH (finite field)"),
    "x25519": (KEX, "X25519"),
    "x448": (KEX, "X448"),
}
_WEBCRYPTO = {
    "ECDH": (KEX, "ECDH (WebCrypto)"),
    "X25519": (KEX, "X25519 (WebCrypto)"),
    "RSA-OAEP": (KEX, "RSA-OAEP (WebCrypto)"),
    "ECDSA": (SIG, "ECDSA (WebCrypto)"),
    "RSASSA-PKCS1-v1_5": (SIG, "RSA PKCS#1 v1.5 (WebCrypto)"),
    "RSA-PSS": (SIG, "RSA-PSS (WebCrypto)"),
    "Ed25519": (SIG, "Ed25519 (WebCrypto)"),
}
_Q = r"""['"`]"""


def _keygen(kind: str) -> tuple | None:
    """Node ``generateKeyPair('rsa')`` or jose ``generateKeyPair('ES256')``."""
    if kind.lower() in _KEYGEN_TYPES:
        rule, algo = _KEYGEN_TYPES[kind.lower()]
        return rule, algo, "key pair generated"
    return jwt_alg(kind)


_OLD_JS_TLS = {
    "TLSv1": "TLS 1.0",
    "TLSv1.1": "TLS 1.1",
    "SSLv3": "SSL 3.0",
    "TLSv1_method": "TLS 1.0",
    "TLSv1_1_method": "TLS 1.1",
    "SSLv3_method": "SSL 3.0",
    "SSLv2_method": "SSL 2.0",
}

JS_PATTERNS = [
    (
        re.compile(rf"generateKeyPair(?:Sync)?\s*\(\s*{_Q}([\w-]+){_Q}"),
        "js:crypto.generateKeyPair",
        lambda m: _keygen(m.group(1)),
    ),
    (
        re.compile(r"\bcreateECDH\s*\(\s*['\"`]?([\w-]*)"),
        "js:crypto.createECDH",
        lambda m: (KEX, f"ECDH ({m.group(1)})" if m.group(1) else "ECDH", ""),
    ),
    (
        re.compile(r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\("),
        "js:crypto.createDiffieHellman",
        lambda m: (KEX, "DH (finite field)", ""),
    ),
    (
        re.compile(r"\bcrypto\.diffieHellman\s*\("),
        "js:crypto.diffieHellman",
        lambda m: (KEX, "DH/ECDH (crypto.diffieHellman)", ""),
    ),
    (
        # Node's crypto.createSign('SHA256'); not jws.createSign({...}) (a JWS stream)
        re.compile(
            rf"(?:\bcrypto\.create(?:Sign|Verify)\s*\(\s*|(?<![.\w])create(?:Sign|Verify)\s*\(\s*(?={_Q})){_Q}?([\w-]*)"
        ),
        "js:crypto.createSign",
        lambda m: (SIG, "classical signature (RSA/ECDSA/DSA, from the key)", m.group(1)),
    ),
    (
        re.compile(r"\b(?:publicEncrypt|privateDecrypt)\s*\("),
        "js:crypto.publicEncrypt",
        lambda m: (KEX, "RSA encryption (key transport)", ""),
    ),
    (
        re.compile(rf"\bcreateHash\s*\(\s*{_Q}(md5|sha1|sha-1|md4){_Q}", re.I),
        "js:crypto.createHash",
        lambda m: (HASH, "MD5" if "md" in m.group(1).lower() else "SHA-1", ""),
    ),
    (
        re.compile(
            rf"\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*{_Q}(des[\w-]*|rc4[\w-]*|bf[\w-]*|blowfish[\w-]*|rc2[\w-]*){_Q}",
            re.I,
        ),
        "js:crypto.createCipheriv",
        lambda m: (CIPHER, m.group(1).upper(), ""),
    ),
    (
        re.compile(rf"\b(?:minVersion|maxVersion)\s*:\s*{_Q}(TLSv1(?:\.1)?|SSLv3){_Q}"),
        "js:tls.minVersion",
        lambda m: (
            (TLS, _OLD_JS_TLS[m.group(1)], "minimum TLS version")
            if m.group(0).startswith("minVersion")
            else None
        ),
    ),
    (
        re.compile(rf"\bsecureProtocol\s*:\s*{_Q}(\w+){_Q}"),
        "js:tls.secureProtocol",
        lambda m: (
            (TLS, _OLD_JS_TLS[m.group(1)], "secureProtocol") if m.group(1) in _OLD_JS_TLS else None
        ),
    ),
    # jsonwebtoken: { algorithm: 'RS256' } / { algorithms: ['RS256', 'none'] }
    (
        re.compile(rf"\b(?:algorithm|alg)\s*:\s*{_Q}([\w+-]+){_Q}"),
        "js:jwt-algorithm",
        lambda m: jwt_alg(m.group(1)),
    ),
    (
        re.compile(r"\balgorithms\s*:\s*\[([^\]]*)\]"),
        "js:jwt-algorithms",
        None,  # list: handled specially in detect_js
    ),
    (
        re.compile(r"\bnew\s+(?:jose\.)?UnsecuredJWT\s*\("),
        "js:jose.UnsecuredJWT",
        lambda m: (JWT, 'JWT alg "none" (jose UnsecuredJWT)', ""),
    ),
]
_WEBCRYPTO_RE = re.compile(rf"\bname\s*:\s*{_Q}({'|'.join(map(re.escape, _WEBCRYPTO))}){_Q}")
_JS_PQ = re.compile(rf"{_Q}(ML-KEM-\d+|ML-DSA-\d+|X25519MLKEM768|SLH-DSA[\w-]*){_Q}")


def detect_js(text: str) -> list[Hit]:
    patterns = []
    for pattern, detector, decide in JS_PATTERNS:
        if decide is None:  # algorithms: [ ... ]
            decide = _algorithms_list
        patterns.append((pattern, detector, decide))
    if "subtle" in text:  # WebCrypto names only mean something next to crypto.subtle
        patterns.append(
            (_WEBCRYPTO_RE, "js:webcrypto", lambda m: (*_WEBCRYPTO[m.group(1)], "WebCrypto"))
        )
    if re.search(r"\bsubtle\b|\bcrypto\b|\bjose\b|\btls\b", text):
        patterns.append(
            (
                _JS_PQ,
                "js:pq-algorithm",
                lambda m: (
                    PQ,
                    m.group(1),
                    "post-quantum algorithm name",
                    {"purpose": Purpose.SIGNATURE if "DSA" in m.group(1) else Purpose.KEY_EXCHANGE},
                ),
            )
        )
    hits = _scan(text, patterns, ("//", "*", "/*"))
    return hits


def _algorithms_list(m: re.Match[str]):
    # Returns the first classified entry; the 'none' case wins because it is the worst.
    algs = re.findall(r"""['"`]([\w+-]+)['"`]""", m.group(1))
    mapped = [jwt_alg(a) for a in algs]
    mapped = [x for x in mapped if x]
    for x in mapped:
        if x[0] == JWT:
            return x
    return mapped[0] if mapped else None


# --- Go -------------------------------------------------------------------------

_GO_IMPORTS = {
    "crypto/rsa": (SIG, "RSA", "RSA keys sign, or encrypt (key transport)"),
    "crypto/ecdsa": (SIG, "ECDSA", ""),
    "crypto/ed25519": (SIG, "Ed25519", ""),
    "crypto/dsa": (SIG, "DSA", ""),
    "crypto/elliptic": (SIG, "elliptic curves (ECDSA/ECDH)", "low-level curve package"),
    "crypto/ecdh": (KEX, "ECDH", ""),
    "golang.org/x/crypto/curve25519": (KEX, "X25519", ""),
    "crypto/md5": (HASH, "MD5", ""),
    "crypto/sha1": (HASH, "SHA-1", ""),
    "crypto/des": (CIPHER, "DES/3DES", ""),
    "crypto/rc4": (CIPHER, "RC4", ""),
    "golang.org/x/crypto/blowfish": (CIPHER, "Blowfish", ""),
    "crypto/mlkem": (PQ, "ML-KEM", "Go standard library ML-KEM (FIPS 203)"),
    "github.com/cloudflare/circl/kem/mlkem": (PQ, "ML-KEM", "CIRCL"),
    "github.com/cloudflare/circl/sign/mldsa": (PQ, "ML-DSA", "CIRCL"),
}
_GO_IMPORT_LINE = re.compile(r'^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"]+)"')
_GO_OLD_TLS = {
    "VersionSSL30": "SSL 3.0",
    "VersionTLS10": "TLS 1.0",
    "VersionTLS11": "TLS 1.1",
}


def detect_go(text: str) -> list[Hit]:
    hits: list[Hit] = []
    lines = text.splitlines()
    in_block = False
    for no, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("//"):
            continue
        # imports: `import "crypto/rsa"` or inside `import ( ... )`
        if s.startswith("import ("):
            in_block = True
            continue
        if in_block and s.startswith(")"):
            in_block = False
            continue
        if in_block or s.startswith("import "):
            m = _GO_IMPORT_LINE.match(s)
            if m and m.group(1) in _GO_IMPORTS:
                rule, algo, note = _GO_IMPORTS[m.group(1)]
                kw = {"purpose": Purpose.SIGNATURE} if algo == "ML-DSA" else {}
                hits.append(
                    Hit(rule, algo, f"go:import {m.group(1)}", no, redact(line), note, **kw)
                )
            continue
        m = re.search(r"\bMinVersion\s*[:=]\s*tls\.(Version\w+)", s)
        if m and m.group(1) in _GO_OLD_TLS:
            hits.append(
                Hit(TLS, _GO_OLD_TLS[m.group(1)], "go:tls.Config.MinVersion", no, redact(line), "")
            )
        # RSA encryption = key transport (the import alone can't tell sign from encrypt)
        m = re.search(
            r"\brsa\.(EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15\w*)\s*\(", s
        )
        if m:
            algo = "RSA-OAEP" if "OAEP" in m.group(1) else "RSA PKCS#1 v1.5 encryption"
            hits.append(
                Hit(
                    KEX,
                    algo,
                    f"go:rsa.{m.group(1)}",
                    no,
                    redact(line),
                    "RSA encryption = key transport",
                )
            )
        # golang-jwt: jwt.SigningMethodRS256 etc.
        m = re.search(
            r"\bjwt\.(SigningMethod(?:RS|ES|PS)\d{3}|SigningMethodEdDSA|SigningMethodNone|UnsafeAllowNoneSignatureType|SigningMethodHS\d{3})\b",
            s,
        )
        if m:
            name = m.group(1)
            if "None" in name:
                hits.append(
                    Hit(
                        JWT,
                        'JWT alg "none" (golang-jwt)',
                        "go:jwt.SigningMethodNone",
                        no,
                        redact(line),
                        "",
                    )
                )
            elif "HS" in name:
                hits.append(
                    Hit(
                        None,
                        f"JWT {name[13:]} (HMAC)",
                        "go:jwt.SigningMethod",
                        no,
                        redact(line),
                        "",
                        purpose=Purpose.SYMMETRIC,
                        quantum_risk=QuantumRisk.LOW,
                    )
                )
            else:
                hits.append(
                    Hit(
                        SIG,
                        f"JWT {name[13:]} signature",
                        "go:jwt.SigningMethod",
                        no,
                        redact(line),
                        "",
                    )
                )
        if re.search(r"\btls\.X25519MLKEM768\b|\bmlkem\.(?:New|Generate)", s):
            hits.append(
                Hit(
                    PQ,
                    "X25519MLKEM768" if "X25519MLKEM768" in s else "ML-KEM",
                    "go:pq",
                    no,
                    redact(line),
                    "",
                )
            )
        # CurvePreferences without the hybrid switches post-quantum key exchange off.
        m = re.search(r"\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{([^}]*)\}", s)
        if m and "MLKEM" not in m.group(1) and m.group(1).strip():
            hits.append(
                Hit(
                    KEX,
                    "TLS curve list without X25519MLKEM768",
                    "go:tls.Config.CurvePreferences",
                    no,
                    redact(line),
                    "an explicit CurvePreferences list disables Go's default hybrid post-quantum key exchange",
                )
            )
    return _dedupe(hits)


# --- configuration files ----------------------------------------------------------


def _tokens(value: str) -> list[str]:
    return [t for t in re.split(r"[\s:,;]+", value) if t]


def detect_nginx(text: str) -> list[Hit]:
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        m = re.match(r"ssl_protocols\s+([^;]+);?", s)
        if m:
            old = [t for t in _tokens(m.group(1)) if t in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")]
            if old:
                hits.append(
                    Hit(TLS, ", ".join(old), "conf:nginx.ssl_protocols", no, redact(line), "nginx")
                )
        m = re.match(r"ssl_ciphers\s+['\"]?([^;'\"]+)", s)
        if m:
            weak = [
                t
                for t in _tokens(m.group(1))
                if not t.startswith(("!", "-")) and re.search(r"RC4|(^|-)DES|3DES|NULL|EXPORT", t)
            ]
            if weak:
                hits.append(
                    Hit(
                        CIPHER,
                        ", ".join(weak[:4]),
                        "conf:nginx.ssl_ciphers",
                        no,
                        redact(line),
                        "nginx",
                    )
                )
        m = re.match(r"ssl_ecdh_curve\s+([^;]+);?", s)
        if m and "mlkem" in m.group(1).lower():
            hits.append(
                Hit(
                    PQ,
                    "X25519MLKEM768 (TLS group)",
                    "conf:nginx.ssl_ecdh_curve",
                    no,
                    redact(line),
                    "post-quantum hybrid group offered",
                )
            )
        elif m and m.group(1).strip() != "auto":
            hits.append(
                Hit(
                    KEX,
                    f"TLS groups {m.group(1).strip()} (no X25519MLKEM768)",
                    "conf:nginx.ssl_ecdh_curve",
                    no,
                    redact(line),
                    "explicit group list without a post-quantum hybrid",
                )
            )
        # Apache httpd: `SSLProtocol all -SSLv3` still allows TLS 1.0 and 1.1
        m = re.match(r"SSLProtocol\s+(.+)", s, re.I)
        if m:
            toks = _tokens(m.group(1))
            allowed = {t.lstrip("+") for t in toks if not t.startswith("-")}
            removed = {t[1:] for t in toks if t.startswith("-")}
            old = []
            for v in ("SSLv3", "TLSv1", "TLSv1.1"):
                if v in allowed or ("all" in allowed and v not in removed and v != "SSLv3"):
                    old.append(v)
            if old:
                hits.append(
                    Hit(TLS, ", ".join(old), "conf:apache.SSLProtocol", no, redact(line), "Apache")
                )
    return hits


_SSH_PQ = ("mlkem", "sntrup")


def detect_sshd(text: str) -> list[Hit]:
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        m = re.match(r"(\w+)\s+(.+)", s)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2)
        if key == "kexalgorithms":
            if value.startswith(("+", "-", "^")):
                continue  # modifies the default list, which already has PQ hybrids
            if not any(p in value for p in _SSH_PQ):
                hits.append(
                    Hit(
                        KEX,
                        "SSH KexAlgorithms without a PQ hybrid",
                        "conf:ssh.KexAlgorithms",
                        no,
                        redact(line),
                        "",
                    )
                )
            else:
                hits.append(
                    Hit(
                        PQ,
                        "SSH PQ hybrid key exchange",
                        "conf:ssh.KexAlgorithms",
                        no,
                        redact(line),
                        "",
                    )
                )
        elif key in ("hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"):
            hits.append(
                Hit(SIG, f"SSH {m.group(1)}", "conf:ssh.HostKeyAlgorithms", no, redact(line), "")
            )
        elif key == "ciphers" and re.search(r"3des|arcfour|blowfish|cast128", value):
            hits.append(Hit(CIPHER, "SSH legacy cipher", "conf:ssh.Ciphers", no, redact(line), ""))
    return hits


_AWS_OLD_POLICY = re.compile(
    r"ELBSecurityPolicy-(2016-08|2015-05|TLS-1-0-|TLS-1-1-|FS-2018-06|FS-1-1-)"
)


def detect_terraform(text: str) -> list[Hit]:
    hits = []
    lines = text.splitlines()
    for start, block_type, body in _tf_blocks(lines):
        if block_type == "google_compute_ssl_policy":
            mtv = _tf_attr(body, "min_tls_version")
            if mtv is None:
                hits.append(
                    Hit(
                        TLS,
                        "TLS 1.0 (min_tls_version not set; Google's default is TLS_1_0)",
                        "tf:google_compute_ssl_policy",
                        start,
                        redact(lines[start - 1]),
                        "",
                    )
                )
            elif mtv[1] in ("TLS_1_0", "TLS_1_1"):
                hits.append(
                    Hit(
                        TLS,
                        mtv[1],
                        "tf:google_compute_ssl_policy",
                        mtv[0],
                        redact(lines[mtv[0] - 1]),
                        "",
                    )
                )
            prof = _tf_attr(body, "profile")
            if prof is None or prof[1] == "COMPATIBLE":
                no = prof[0] if prof else start
                hits.append(
                    Hit(
                        CIPHER,
                        "COMPATIBLE profile (allows 3DES and RSA key exchange suites)",
                        "tf:google_compute_ssl_policy",
                        no,
                        redact(lines[no - 1]),
                        "profile not set defaults to COMPATIBLE" if prof is None else "",
                    )
                )
        elif block_type in ("aws_lb_listener", "aws_alb_listener"):
            pol = _tf_attr(body, "ssl_policy")
            if pol and _AWS_OLD_POLICY.search(pol[1]):
                hits.append(
                    Hit(
                        TLS,
                        pol[1],
                        "tf:aws_lb_listener.ssl_policy",
                        pol[0],
                        redact(lines[pol[0] - 1]),
                        "policy allows TLS 1.0/1.1",
                    )
                )
            elif pol and "-PQ-" in pol[1]:
                hits.append(
                    Hit(
                        PQ,
                        pol[1],
                        "tf:aws_lb_listener.ssl_policy",
                        pol[0],
                        redact(lines[pol[0] - 1]),
                        "post-quantum hybrid TLS policy",
                    )
                )
    return hits


def _tf_blocks(lines: list[str]):
    """Yield (first line number, resource type, [(line number, text)]) per resource block."""
    i = 0
    while i < len(lines):
        m = re.match(r'\s*resource\s+"([\w-]+)"\s+"[^"]*"\s*\{', lines[i])
        if not m:
            i += 1
            continue
        depth, body, j = 0, [], i
        while j < len(lines):
            depth += lines[j].count("{") - lines[j].count("}")
            body.append((j + 1, lines[j]))
            if depth <= 0:
                break
            j += 1
        yield i + 1, m.group(1), body
        i = j + 1


def _tf_attr(body, name: str) -> tuple[int, str] | None:
    for no, line in body:
        m = re.match(rf'\s*{name}\s*=\s*"([^"]*)"', line)
        if m:
            return no, m.group(1)
    return None


# --- generic: every text file ---------------------------------------------------

_PEM = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----"
)
_B64_LINE = re.compile(r"^[\s'\"]*[A-Za-z0-9+/=]{40,}")
_KEY_TYPE = {
    "RSA PRIVATE KEY": "RSA",
    "EC PRIVATE KEY": "EC",
    "DSA PRIVATE KEY": "DSA",
    "OPENSSH PRIVATE KEY": "OpenSSH (type inside the key)",
    "ENCRYPTED PRIVATE KEY": "PKCS#8, encrypted (type inside the key)",
    "PRIVATE KEY": "PKCS#8 (type inside the key)",
    "PGP PRIVATE KEY BLOCK": "PGP",
}


def detect_private_keys(text: str) -> list[Hit]:
    """Committed PEM private keys. The snippet never contains key material.

    A bare header is often just a constant in parsing code
    (``if line == "-----BEGIN RSA PRIVATE KEY-----"``), so we only report it when
    base64 key data (or an encryption header) follows: on the next lines, or
    after a ``\\n`` escape in the same string.
    """
    hits = []
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        m = _PEM.search(line)
        if not m:
            continue
        after = line[m.end() :]
        following = lines[idx + 1 : idx + 4]
        has_body = (
            re.match(r"\\n[A-Za-z0-9+/=]{40,}", after) is not None
            or re.match(r"\\nProc-Type:", after) is not None
            or any(
                _B64_LINE.match(f) or f.startswith(("Proc-Type:", "DEK-Info:")) for f in following
            )
        )
        if not has_body:
            continue
        label = m.group(1)
        key_type = _KEY_TYPE.get(label, label)
        encrypted = "ENCRYPTED" in label or any("Proc-Type: 4,ENCRYPTED" in f for f in following)
        risk = QuantumRisk.MEDIUM if key_type in ("RSA", "EC", "DSA") else QuantumRisk.NONE
        hits.append(
            Hit(
                SECRET,
                f"{key_type} private key",
                "generic:pem-private-key",
                idx + 1,
                f"-----BEGIN {label}----- (key material not shown)",
                "encrypted with a passphrase" if encrypted else "unencrypted",
                quantum_risk=risk,
            )
        )
    return hits


# sslmode=..., ssl-mode=... and useSSL=false, as they appear in connection strings.
_DB = re.compile(
    r"""(?ix)
    (?P<key>\b(?:PG)?sslmode|\bssl[-_]mode|\buseSSL)
    (?P<sep>['"]?\s*[:=]\s*)
    (?P<q>['"]?)(?P<value>disable|allow|prefer|disabled|preferred|false)\b
    """
)
_DB_WHAT = {
    "disable": "sslmode=disable (no TLS)",
    "disabled": "ssl-mode=DISABLED (no TLS)",
    "false": "useSSL=false (no TLS)",
    "allow": "sslmode=allow (TLS only if the server insists)",
    "prefer": "sslmode=prefer (TLS optional, plaintext fallback, no certificate check)",
    "preferred": "ssl-mode=PREFERRED (TLS optional, no certificate check)",
}


def _db_context(line: str, m: re.Match[str]) -> bool:
    """Is this match really a connection setting, not prose or a lookup table?

    Accepted forms:
    * in a URL or DSN on the same line (``://``, ``host=``, ``dbname=``, ``jdbc:``);
    * a quoted value right after the key (keyword argument, JSON or dict entry);
    * the whole line is the setting (a YAML key, or a ``PGSSLMODE`` environment line).
    """
    if re.search(r"://|\bhost\s*=|\bdbname\s*=|jdbc:", line, re.I):
        return True
    rest = line[m.end() :]
    if m.group("q") and rest.startswith(m.group("q")):
        return True
    return (
        re.fullmatch(r"\s*(?:export\s+)?['\"]?", line[: m.start()]) is not None
        and re.fullmatch(r"['\"]?\s*[,;]?\s*", rest) is not None
    )


def detect_db_urls(text: str) -> list[Hit]:
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        if _is_comment(line, ("#", "//", "--")):
            continue
        for m in _DB.finditer(line):
            key, value = m.group("key").lower(), m.group("value").lower()
            # each key has its own vocabulary; anything else is a coincidence
            if key.endswith("sslmode") and value not in ("disable", "allow", "prefer"):
                continue
            if "ssl-mode" in key or "ssl_mode" in key:
                if value not in ("disabled", "preferred", "disable", "prefer"):
                    continue
                value = {"disable": "disabled", "prefer": "preferred"}.get(value, value)
            if key == "usessl" and value != "false":
                continue
            if not _db_context(line, m):
                continue
            hits.append(Hit(DB, _DB_WHAT[value], "generic:db-tls", no, redact(line), ""))
    return _dedupe(hits)


def config_kind(rel_path: str, text: str) -> str | None:
    """Which config detector applies to a file, if any."""
    p = PurePosixPath(rel_path)
    name = p.name.lower()
    if name in ("sshd_config", "ssh_config") or name.startswith(("sshd_config", "ssh_config")):
        return "ssh"
    if p.suffix == ".tf":
        return "terraform"
    if (
        p.suffix in (".conf", ".nginx", ".vhost")
        or "nginx" in name
        or name in ("httpd.conf", "ssl.conf", ".htaccess")
    ) and re.search(r"ssl_protocols|ssl_ciphers|ssl_ecdh_curve|SSLProtocol", text):
        return "nginx"
    return None
