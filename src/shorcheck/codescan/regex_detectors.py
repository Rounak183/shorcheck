"""Line-based detectors for JavaScript/TypeScript, Go, Java/Kotlin/Scala, config
files, committed keys and database URLs.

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
        elif block_type.startswith("google_"):
            hits += _tf_gcp_data(block_type, start, body, lines)
        else:
            hits += _tf_aws_data(block_type, start, body, lines)
    return hits


_TF_TLS_OFF = {"rds.force_ssl": ("0",), "require_secure_transport": ("0", "off", "false")}
_KMS_KEX_USAGE = ("ENCRYPT_DECRYPT", "KEY_AGREEMENT")


def _tf_aws_data(block_type: str, start: int, body, lines) -> list[Hit]:
    """S3, DynamoDB, RDS, KMS and ACM settings in Terraform."""
    hits = []

    def hit(rule, alg, no, note="", **kw):
        return Hit(rule, alg, f"tf:{block_type}", no, redact(lines[no - 1]), note, **kw)

    if block_type in ("aws_db_parameter_group", "aws_rds_cluster_parameter_group"):
        for i, (_no, line) in enumerate(body):
            m = re.match(r'\s*name\s*=\s*"(rds\.force_ssl|require_secure_transport)"', line)
            if not m:
                continue
            for vno, vline in body[i + 1 : i + 4]:
                v = re.match(r'\s*value\s*=\s*"?([^"\s]+)"?', vline)
                if v:
                    if v.group(1).lower() in _TF_TLS_OFF[m.group(1)]:
                        hits.append(
                            hit(
                                DB,
                                f"{m.group(1)} = {v.group(1)}",
                                vno,
                                "RDS accepts connections without TLS",
                            )
                        )
                    break
    elif block_type in ("aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance"):
        ca = _tf_attr(body, "ca_cert_identifier")
        if ca:
            alg = "ECDSA" if "ecc" in ca[1] else "RSA"
            hits.append(
                hit(
                    None,
                    f"{alg} (RDS server CA {ca[1]})",
                    ca[0],
                    "server certificate CA: classical, AWS's to replace",
                    purpose=Purpose.CERTIFICATE,
                    quantum_risk=QuantumRisk.MEDIUM,
                )
            )
    elif block_type == "aws_kms_key":
        spec = _tf_attr(body, "customer_master_key_spec") or _tf_attr(body, "key_spec")
        usage = _tf_attr(body, "key_usage")
        if spec and not spec[1].startswith(("SYMMETRIC", "HMAC")):
            u = usage[1] if usage else "ENCRYPT_DECRYPT"
            if spec[1].startswith("ML_DSA"):
                hits.append(
                    hit(
                        PQ,
                        spec[1],
                        spec[0],
                        "post-quantum KMS signing key",
                        purpose=Purpose.SIGNATURE,
                    )
                )
            elif u in _KMS_KEX_USAGE:
                hits.append(hit(KEX, f"{spec[1]} ({u})", spec[0], "KMS key"))
            else:
                hits.append(hit(SIG, f"{spec[1]} ({u})", spec[0], "KMS key"))
    elif block_type == "aws_acm_certificate":
        alg = _tf_attr(body, "key_algorithm")
        if alg:
            hits.append(hit(SIG, f"{alg[1]} (ACM certificate)", alg[0], "certificate key"))
    elif block_type == "aws_s3_bucket":
        hits.append(
            hit(
                None,
                "AES-256 (S3 at rest)",
                start,
                "encrypted at rest by default",
                purpose=Purpose.SYMMETRIC,
                quantum_risk=QuantumRisk.LOW,
            )
        )
    elif block_type == "aws_dynamodb_table":
        hits.append(
            hit(
                None,
                "AES-256 (DynamoDB at rest)",
                start,
                "encrypted at rest by default",
                purpose=Purpose.SYMMETRIC,
                quantum_risk=QuantumRisk.LOW,
            )
        )
    return hits


_GCP_AT_REST = {
    "google_storage_bucket": "Cloud Storage",
    "google_firestore_database": "Firestore",
    "google_spanner_database": "Spanner",
    "google_bigtable_instance": "Bigtable",
}


def _tf_bool(body, name: str) -> tuple[int, bool] | None:
    for no, line in body:
        m = re.match(rf"\s*{name}\s*=\s*(true|false)\b", line)
        if m:
            return no, m.group(1) == "true"
    return None


def _tf_gcp_data(block_type: str, start: int, body, lines) -> list[Hit]:
    """Cloud SQL, AlloyDB, Memorystore, Cloud KMS and storage settings in Terraform."""
    from ..gcp.collectors import kms_algorithm

    hits = []

    def hit(rule, alg, no, note="", **kw):
        return Hit(rule, alg, f"tf:{block_type}", no, redact(lines[no - 1]), note, **kw)

    if block_type == "google_sql_database_instance":
        mode = _tf_attr(body, "ssl_mode")
        req = _tf_bool(body, "require_ssl")
        if mode and mode[1] == "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
            hits.append(
                hit(
                    DB,
                    f"ssl_mode = {mode[1]}",
                    mode[0],
                    "Cloud SQL accepts connections without TLS",
                )
            )
        elif not mode and req and not req[1]:
            hits.append(
                hit(DB, "require_ssl = false", req[0], "Cloud SQL accepts connections without TLS")
            )
        elif not mode and not (req and req[1]):
            hits.append(
                hit(
                    DB,
                    "ssl_mode not set",
                    start,
                    "Cloud SQL's default (ALLOW_UNENCRYPTED_AND_ENCRYPTED) accepts connections "
                    'without TLS: set ssl_mode = "ENCRYPTED_ONLY" in ip_configuration',
                )
            )
    elif block_type == "google_alloydb_instance":
        mode = _tf_attr(body, "ssl_mode")
        if mode and mode[1] in ("ALLOW_UNENCRYPTED_AND_ENCRYPTED", "SSL_MODE_ALLOW"):
            hits.append(
                hit(DB, f"ssl_mode = {mode[1]}", mode[0], "AlloyDB accepts connections without TLS")
            )
    elif block_type in ("google_redis_instance", "google_redis_cluster"):
        mode = _tf_attr(body, "transit_encryption_mode")
        if mode is None or mode[1] in ("DISABLED", "TRANSIT_ENCRYPTION_MODE_DISABLED"):
            hits.append(
                hit(
                    DB,
                    f"transit_encryption_mode = {mode[1]}"
                    if mode
                    else "transit_encryption_mode not set",
                    mode[0] if mode else start,
                    "Memorystore Redis without in-transit encryption (off by default); it "
                    "can only be set when the instance is created",
                )
            )
    elif block_type == "google_kms_crypto_key":
        alg = _tf_attr(body, "algorithm")
        if alg:
            label, purpose, size, risk = kms_algorithm(alg[1])
            if risk == QuantumRisk.NONE and purpose != Purpose.SYMMETRIC:
                hits.append(hit(PQ, alg[1], alg[0], "post-quantum Cloud KMS key", purpose=purpose))
            elif risk == QuantumRisk.HIGH:
                hits.append(hit(KEX, f"{alg[1]} (Cloud KMS)", alg[0], "KMS key"))
            elif risk == QuantumRisk.MEDIUM:
                hits.append(hit(SIG, f"{alg[1]} (Cloud KMS)", alg[0], "KMS key"))
    elif block_type in _GCP_AT_REST:
        cmek = _tf_attr(body, "default_kms_key_name") or _tf_attr(body, "kms_key_name")
        hits.append(
            hit(
                None,
                f"AES-256 ({_GCP_AT_REST[block_type]} at rest)",
                start,
                "customer-managed KMS key"
                if cmek
                else "encrypted at rest by default (Google-managed key)",
                purpose=Purpose.SYMMETRIC,
                quantum_risk=QuantumRisk.LOW,
            )
        )
    return hits


def tf_s3_buckets(text: str) -> list[tuple[int, str, str]]:
    """(line, resource name, line text) of every aws_s3_bucket resource."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r'\s*resource\s+"aws_s3_bucket"\s+"([^"]+)"', line)
        if m:
            out.append((n, m.group(1), line))
    return out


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
    if is_jvm_config(rel_path, text):
        return "jvm"
    return None


# --- Java / Kotlin / Scala (JVM) ----------------------------------------------------
#
# The JCA names the algorithm as a string literal: KeyPairGenerator.getInstance("RSA"),
# Cipher.getInstance("RSA/ECB/OAEPPadding"), Signature.getInstance("SHA256withECDSA").
# That literal is what we anchor on; an algorithm read from config is not seen.

_JS_STR = r'"([^"\\]{1,80})"'


def _pq_name(a: str) -> tuple | None:
    u = a.upper()
    if u.startswith(("ML-KEM", "MLKEM", "KYBER")):
        return PQ, "ML-KEM", "post-quantum KEM", {"purpose": Purpose.KEY_EXCHANGE}
    if u.startswith(("ML-DSA", "MLDSA", "DILITHIUM")):
        return PQ, "ML-DSA", "post-quantum signature", {"purpose": Purpose.SIGNATURE}
    if u.startswith(("SLH-DSA", "SLHDSA", "SPHINCS")):
        return PQ, "SLH-DSA", "post-quantum signature", {"purpose": Purpose.SIGNATURE}
    return None


def _jca_key(alg: str) -> tuple | None:
    """KeyPairGenerator / KeyFactory / KeyPairGeneratorSpi algorithm names."""
    u = alg.upper()
    if u in ("RSA", "RSASSA-PSS"):
        return SIG, "RSA", ""
    if u in ("EC", "ECDSA"):
        return SIG, "EC key (ECDSA or ECDH)", ""
    if u == "DSA":
        return SIG, "DSA", ""
    if u in ("ED25519", "ED448", "EDDSA"):
        return SIG, {"ED25519": "Ed25519", "ED448": "Ed448"}.get(u, "EdDSA"), ""
    if u in ("DH", "DIFFIEHELLMAN"):
        return KEX, "DH (finite field)", ""
    if u in ("X25519", "X448", "XDH"):
        return KEX, alg if u != "XDH" else "XDH (X25519/X448)", ""
    return _pq_name(alg)


def _jca_agreement(alg: str) -> tuple | None:
    u = alg.upper()
    if u in ("ECDH", "ECCDH", "ECMQV", "ECDHC"):
        return KEX, "ECDH", ""
    if u in ("DH", "DIFFIEHELLMAN"):
        return KEX, "DH (finite field)", ""
    if u in ("X25519", "X448", "XDH"):
        return KEX, alg if u != "XDH" else "XDH (X25519/X448)", ""
    return _pq_name(alg)


def _jca_kem(alg: str) -> tuple | None:
    if alg.upper().startswith("DHKEM"):
        return KEX, "DHKEM (ECDH-based KEM)", ""
    return _pq_name(alg)


def _jca_signature(alg: str) -> list[tuple]:
    """``SHA256withRSA``, ``SHA1withECDSA``, ``Ed25519``, ``RSASSA-PSS``, ``ML-DSA-65``."""
    pq = _pq_name(alg)
    if pq:
        return [pq]
    digest, _, key = alg.rpartition("with")
    key = (key or alg).upper()
    out: list[tuple] = []
    if key.startswith(("RSA", "RSASSA")):
        out.append((SIG, "RSA signature", alg))
    elif key.startswith(("ECDSA", "PLAIN-ECDSA", "CVC-ECDSA", "ECNR")):
        out.append((SIG, "ECDSA signature", alg))
    elif key.startswith("DSA"):
        out.append((SIG, "DSA signature", alg))
    elif key in ("ED25519", "ED448", "EDDSA"):
        out.append((SIG, f"{alg} signature", ""))
    if digest.upper().replace("-", "") in ("MD5", "MD2", "SHA1", "SHA"):
        out.append((HASH, "MD5" if digest.upper().startswith("MD") else "SHA-1", f"in {alg}"))
    return out


_JCA_LEGACY_CIPHERS = {
    "DES": "DES",
    "DESEDE": "3DES",
    "TRIPLEDES": "3DES",
    "DESEDEWRAP": "3DES",
    "RC4": "RC4",
    "ARCFOUR": "RC4",
    "BLOWFISH": "Blowfish",
    "RC2": "RC2",
}


def _jca_cipher(transformation: str) -> list[tuple]:
    alg, _, rest = transformation.partition("/")
    mode = rest.split("/")[0].upper() if rest else ""
    u = alg.upper()
    if u == "RSA":
        return [(KEX, "RSA encryption (key transport)", transformation)]
    if u in ("ECIES", "ECIESWITHAES-CBC"):
        return [(KEX, "ECIES (ECDH key agreement)", transformation)]
    if u in _JCA_LEGACY_CIPHERS:
        return [(CIPHER, _JCA_LEGACY_CIPHERS[u], transformation)]
    if u.startswith("AES") and (mode == "ECB" or not rest):
        note = (
            'Cipher.getInstance("AES") means AES/ECB/PKCS5Padding'
            if not rest
            else "ECB encrypts equal blocks to equal ciphertext"
        )
        return [(CIPHER, "AES in ECB mode", note)]
    return []


def _jca_digest(alg: str) -> tuple | None:
    u = alg.upper().replace("-", "")
    if u in ("MD5", "MD2", "MD4"):
        return HASH, alg.upper(), ""
    if u in ("SHA1", "SHA"):
        return HASH, "SHA-1", ""
    return None


_JVM_OLD_TLS = re.compile(r'"(SSLv3|SSLv2|SSL|TLSv1(?![.\d])|TLSv1\.1)"')
_JVM_OLD_TLS_NAME = {
    "SSL": "SSL (any version)",
    "SSLv2": "SSL 2.0",
    "SSLv3": "SSL 3.0",
    "TLSv1": "TLS 1.0",
    "TLSv1.1": "TLS 1.1",
}

_BC_CLASSES = {
    "RSAKeyPairGenerator": (SIG, "RSA", "BouncyCastle"),
    "RSADigestSigner": (SIG, "RSA signature", "BouncyCastle"),
    "PSSSigner": (SIG, "RSA-PSS signature", "BouncyCastle"),
    "RSAEngine": (KEX, "RSA encryption (key transport)", "BouncyCastle"),
    "OAEPEncoding": (KEX, "RSA-OAEP (key transport)", "BouncyCastle"),
    "PKCS1Encoding": (KEX, "RSA PKCS#1 v1.5 encryption (key transport)", "BouncyCastle"),
    "ECKeyPairGenerator": (SIG, "EC key (ECDSA or ECDH)", "BouncyCastle"),
    "ECDSASigner": (SIG, "ECDSA signature", "BouncyCastle"),
    "DSASigner": (SIG, "DSA signature", "BouncyCastle"),
    "Ed25519Signer": (SIG, "Ed25519 signature", "BouncyCastle"),
    "Ed25519KeyPairGenerator": (SIG, "Ed25519", "BouncyCastle"),
    "ECDHBasicAgreement": (KEX, "ECDH", "BouncyCastle"),
    "ECDHCBasicAgreement": (KEX, "ECDH", "BouncyCastle"),
    "X25519Agreement": (KEX, "X25519", "BouncyCastle"),
    "X25519KeyPairGenerator": (KEX, "X25519", "BouncyCastle"),
    "DHBasicAgreement": (KEX, "DH (finite field)", "BouncyCastle"),
    "DHKeyPairGenerator": (KEX, "DH (finite field)", "BouncyCastle"),
    "DESedeEngine": (CIPHER, "3DES", "BouncyCastle"),
    "DESEngine": (CIPHER, "DES", "BouncyCastle"),
    "RC4Engine": (CIPHER, "RC4", "BouncyCastle"),
    "BlowfishEngine": (CIPHER, "Blowfish", "BouncyCastle"),
    "MD5Digest": (HASH, "MD5", "BouncyCastle"),
    "SHA1Digest": (HASH, "SHA-1", "BouncyCastle"),
    # Nimbus JOSE: JWK generation
    "RSAKeyGenerator": (SIG, "RSA (JWK)", "Nimbus JOSE"),
    "ECKeyGenerator": (SIG, "EC key (JWK)", "Nimbus JOSE"),
    # Spring Security legacy password encoders
    "Md5PasswordEncoder": (HASH, "MD5", "password encoder"),
    "ShaPasswordEncoder": (HASH, "SHA-1", "password encoder"),
    "LdapShaPasswordEncoder": (HASH, "SHA-1", "password encoder"),
}
_BC_PQ = re.compile(
    r"\b(?:new\s+)?(MLKEM\w*|Kyber\w*|MLDSA\w*|Dilithium\w*|SLHDSA\w*|SPHINCSPlus\w*)"
    r"(?:KeyPairGenerator|Generator|Extractor|Signer|Parameters)\b"
)
# `new X(` in Java, plain `X(` in Kotlin
_BC_RE = re.compile(r"\b(?:new\s+)?(" + "|".join(_BC_CLASSES) + r")\s*[(<]")

_AUTH0_JWT = {
    "RSA256": "RS256",
    "RSA384": "RS384",
    "RSA512": "RS512",
    "ECDSA256": "ES256",
    "ECDSA256K": "ES256K",
    "ECDSA384": "ES384",
    "ECDSA512": "ES512",
    "HMAC256": "HS256",
    "HMAC384": "HS384",
    "HMAC512": "HS512",
    "none": "none",
}


def _compared(m: re.Match[str]) -> bool:
    """``Jwts.SIG.NONE.getId().equals(alg)``: code that checks for (and usually rejects)
    an algorithm, not code that uses it."""
    after = m.string[m.end() :]
    return bool(
        re.match(r"\s*\.(?:getId|getName|equals|name)\b", after)
        or re.search(r"==|!=|\bequals(?:IgnoreCase)?\s*\(", m.string)
    )


def _tls_list_context(line: str) -> bool:
    """OkHttp ``tlsVersions(TlsVersion.TLS_1_0, ...)``, on one line or one entry per line."""
    return "tlsVersions" in line or re.fullmatch(r"\s*TlsVersion\.\w+\s*,\s*", line) is not None


def _one(t: tuple | None) -> list[tuple]:
    return [t] if t else []


JVM_PATTERNS: list[tuple[re.Pattern[str], str, Callable[[re.Match[str]], list[tuple]]]] = [
    (
        re.compile(rf"\b(?:KeyPairGenerator|KeyFactory)\.getInstance\s*\(\s*{_JS_STR}"),
        "jvm:KeyPairGenerator.getInstance",
        lambda m: _one(_jca_key(m.group(1))),
    ),
    (
        re.compile(rf"\bKeyAgreement\.getInstance\s*\(\s*{_JS_STR}"),
        "jvm:KeyAgreement.getInstance",
        lambda m: _one(_jca_agreement(m.group(1))),
    ),
    (
        re.compile(rf"\bKEM\.getInstance\s*\(\s*{_JS_STR}"),
        "jvm:KEM.getInstance",
        lambda m: _one(_jca_kem(m.group(1))),
    ),
    (
        re.compile(rf"\bSignature\.getInstance\s*\(\s*{_JS_STR}"),
        "jvm:Signature.getInstance",
        lambda m: _jca_signature(m.group(1)),
    ),
    (
        re.compile(rf"\bCipher\.getInstance\s*\(\s*{_JS_STR}"),
        "jvm:Cipher.getInstance",
        lambda m: _jca_cipher(m.group(1)),
    ),
    (
        re.compile(rf"\bMessageDigest\.getInstance\s*\(\s*{_JS_STR}"),
        "jvm:MessageDigest.getInstance",
        lambda m: _one(_jca_digest(m.group(1))),
    ),
    (
        # Apache Commons Codec / Spring DigestUtils, Guava Hashing
        re.compile(
            r"\b(?:DigestUtils\.(md5|md2|sha1|sha)(?:Hex|DigestAsHex|Digest)?|Hashing\.(md5|sha1))\s*\("
        ),
        "jvm:DigestUtils",
        lambda m: [(HASH, "MD5" if (m.group(1) or m.group(2)).startswith("md") else "SHA-1", "")],
    ),
    (
        re.compile(rf"\bSSLContext\.getInstance\s*\(\s*{_JS_STR}"),
        "jvm:SSLContext.getInstance",
        lambda m: (
            [(TLS, _JVM_OLD_TLS_NAME[m.group(1)], "SSLContext protocol")]
            if m.group(1) in _JVM_OLD_TLS_NAME
            else []
        ),
    ),
    (
        re.compile(r"\b(?:TlsVersion\.(TLS_1_0|TLS_1_1|SSL_3_0))\b"),
        "jvm:okhttp.TlsVersion",
        lambda m: (
            [
                (
                    TLS,
                    {"TLS_1_0": "TLS 1.0", "TLS_1_1": "TLS 1.1", "SSL_3_0": "SSL 3.0"}[m.group(1)],
                    "",
                )
            ]
            if _tls_list_context(m.string)
            else []
        ),
    ),
    (_BC_RE, "jvm:new", lambda m: [_BC_CLASSES[m.group(1)]]),
    (_BC_PQ, "jvm:pq-class", lambda m: _one(_pq_name(m.group(1)))),
    (
        # jjwt SignatureAlgorithm.RS256 / Jwts.SIG.ES256; Nimbus JWSAlgorithm / JWEAlgorithm
        re.compile(
            r"\b(?:SignatureAlgorithm|JWSAlgorithm|JWEAlgorithm|Jwts\.SIG|Jwts\.KEY)\.([A-Za-z]\w*)\b"
        ),
        "jvm:jwt-algorithm",
        lambda m: [] if _compared(m) else _one(jwt_alg(m.group(1).replace("_", "-"))),
    ),
    (
        re.compile(r"\bAlgorithm\.(" + "|".join(_AUTH0_JWT) + r")\s*\("),
        "jvm:auth0.Algorithm",
        lambda m: _one(jwt_alg(_AUTH0_JWT[m.group(1)])),
    ),
    (
        re.compile(r"\b(?:new\s+)?PlainJWT\s*\(|\.parseClaimsJwt\s*\(|\.parseUnsecuredClaims\s*\("),
        "jvm:jwt-unsigned",
        lambda m: [(JWT, 'JWT alg "none" (unsigned token accepted)', "")],
    ),
]


def detect_jvm(text: str) -> list[Hit]:
    """Java, Kotlin and Scala sources."""
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        if _is_comment(line, ("//", "*", "/*")):
            continue
        for pattern, detector, decide in JVM_PATTERNS:
            for m in pattern.finditer(line):
                for out in decide(m):
                    rule, algo, note, *extra = out
                    hits.append(
                        Hit(
                            rule,
                            algo,
                            detector,
                            no,
                            redact(line),
                            note,
                            **(extra[0] if extra else {}),
                        )
                    )
        # sslSocket.setEnabledProtocols(new String[]{"TLSv1", ...}) / arrayOf(...)
        if re.search(r"\b(?:setEnabledProtocols|enabledProtocols|setProtocols)\b", line):
            old = [_JVM_OLD_TLS_NAME[t] for t in _JVM_OLD_TLS.findall(line)]
            if old:
                hits.append(
                    Hit(
                        TLS,
                        ", ".join(dict.fromkeys(old)),
                        "jvm:setEnabledProtocols",
                        no,
                        redact(line),
                        "",
                    )
                )
    return _dedupe(hits)


# --- JVM server config: Spring Boot, Tomcat, Jetty, Netty (properties, YAML, XML) -----

_JVM_CONF_PROTOCOLS = re.compile(
    r"""(?ix)\b(enabled[-_]?protocols|sslEnabledProtocols|ssl[-_.]?protocols?|
    tls[-_.]?protocols?|protocols)\s*[:=]\s*["']?([^"'\n<>]+)"""
)
_JVM_CONF_CIPHERS = re.compile(
    r"""(?ix)\b(ciphers|cipher[-_]?suites|ciphersuites|enabled[-_]?cipher[-_]?suites)\s*[:=]\s*["']?([^"'\n<>]+)"""
)
_CONF_TLS_TOKEN = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?![.\d])|TLSv1\.1)\b")


def detect_jvm_config(text: str) -> list[Hit]:
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        if _is_comment(line, ("#", "!", "<!--", "//")):
            continue
        m = _JVM_CONF_PROTOCOLS.search(line)
        if m:
            old = [_JVM_OLD_TLS_NAME[t] for t in _CONF_TLS_TOKEN.findall(m.group(2))]
            if old:
                hits.append(
                    Hit(
                        TLS,
                        ", ".join(dict.fromkeys(old)),
                        "conf:jvm.enabled-protocols",
                        no,
                        redact(line),
                        "",
                    )
                )
        m = _JVM_CONF_CIPHERS.search(line)
        if m:
            toks = _tokens(m.group(2))
            weak = [
                t
                for t in toks
                if re.search(r"RC4|_DES_|3DES|DES40|_NULL_|EXPORT|_anon_", t, re.I)
                and not t.startswith(("!", "-"))
            ]
            if weak:
                hits.append(
                    Hit(
                        CIPHER,
                        ", ".join(weak[:4]),
                        "conf:jvm.ciphers",
                        no,
                        redact(line),
                        "",
                    )
                )
            rsa_kex = [t for t in toks if re.match(r"(?:TLS|SSL)_RSA_WITH_", t)]
            if rsa_kex:
                hits.append(
                    Hit(
                        KEX,
                        "TLS_RSA_* suites (static RSA key exchange)",
                        "conf:jvm.ciphers",
                        no,
                        redact(line),
                        "no forward secrecy, recorded traffic decryptable once the key is broken",
                    )
                )
    return hits


_JVM_CONF_HINT = re.compile(
    r"enabled[-_]?protocols|sslEnabledProtocols|ssl[-_.]?protocol|tls[-_.]?protocol"
    r"|server\.ssl\.|cipher[-_]?suites|\bciphers\s*[:=]",
    re.I,
)


def is_jvm_config(rel_path: str, text: str) -> bool:
    p = PurePosixPath(rel_path)
    return p.suffix.lower() in (".properties", ".yml", ".yaml", ".xml") and bool(
        _JVM_CONF_HINT.search(text)
    )
