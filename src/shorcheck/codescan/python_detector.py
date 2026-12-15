"""Python detector: reads the syntax tree (``ast``), never runs the code.

Why ``ast`` and not a regex: a regex for ``rsa.generate_private_key`` also hits
comments, strings and unrelated variables called ``rsa``. With the syntax tree we
resolve each call through the file's imports, so ``ec.ECDH()`` is reported only
if ``ec`` really is ``cryptography.hazmat.primitives.asymmetric.ec``.

What it cannot do (see the report's Limitations): follow values through
variables or function calls. ``jwt.decode(t, k, algorithms=ALGS)`` is skipped
because ``ALGS`` is not a literal.
"""

from __future__ import annotations

import ast
import re

from ..model import Purpose, QuantumRisk
from .hits import CIPHER, HASH, JWT, KEX, PQ, SIG, TLS, Hit
from .redact import redact

_ASYM = "cryptography.hazmat.primitives.asymmetric"

# Fully qualified call -> (rule, algorithm, note). Calls are matched after the
# file's imports are resolved, so aliases (``import ... as x``) work.
CALLS: dict[str, tuple[str, str, str]] = {
    # --- pyca/cryptography -------------------------------------------------------
    f"{_ASYM}.rsa.generate_private_key": (
        SIG,
        "RSA",
        "RSA key generated; RSA keys sign, or encrypt (key transport, which would be high risk)",
    ),
    f"{_ASYM}.rsa.RSAPrivateNumbers": (SIG, "RSA", "RSA private key built from numbers"),
    f"{_ASYM}.rsa.RSAPublicNumbers": (SIG, "RSA", "RSA public key built from numbers"),
    f"{_ASYM}.ec.generate_private_key": (SIG, "EC key", "EC key generated (ECDSA or ECDH)"),
    f"{_ASYM}.ec.derive_private_key": (SIG, "EC key", "EC key derived (ECDSA or ECDH)"),
    f"{_ASYM}.ec.ECDH": (KEX, "ECDH", "elliptic-curve Diffie-Hellman key agreement"),
    f"{_ASYM}.ec.ECDSA": (SIG, "ECDSA", ""),
    f"{_ASYM}.dsa.generate_private_key": (SIG, "DSA", ""),
    f"{_ASYM}.dsa.generate_parameters": (SIG, "DSA", ""),
    f"{_ASYM}.dh.generate_parameters": (KEX, "DH (finite field)", "Diffie-Hellman parameters"),
    f"{_ASYM}.dh.DHParameterNumbers": (KEX, "DH (finite field)", ""),
    f"{_ASYM}.dh.DHPublicNumbers": (KEX, "DH (finite field)", ""),
    f"{_ASYM}.x25519.X25519PrivateKey.generate": (KEX, "X25519", "X25519 key agreement"),
    f"{_ASYM}.x25519.X25519PrivateKey.from_private_bytes": (KEX, "X25519", ""),
    f"{_ASYM}.x25519.X25519PublicKey.from_public_bytes": (KEX, "X25519", ""),
    f"{_ASYM}.x448.X448PrivateKey.generate": (KEX, "X448", "X448 key agreement"),
    f"{_ASYM}.x448.X448PrivateKey.from_private_bytes": (KEX, "X448", ""),
    f"{_ASYM}.x448.X448PublicKey.from_public_bytes": (KEX, "X448", ""),
    f"{_ASYM}.ed25519.Ed25519PrivateKey.generate": (SIG, "Ed25519", ""),
    f"{_ASYM}.ed25519.Ed25519PrivateKey.from_private_bytes": (SIG, "Ed25519", ""),
    f"{_ASYM}.ed448.Ed448PrivateKey.generate": (SIG, "Ed448", ""),
    f"{_ASYM}.padding.OAEP": (KEX, "RSA-OAEP", "RSA encryption = key transport"),
    f"{_ASYM}.padding.PSS": (SIG, "RSA-PSS", ""),
    # PKCS1v15 is special-cased below: encryption (key transport) vs. signature.
    "cryptography.hazmat.primitives.hashes.MD5": (HASH, "MD5", ""),
    "cryptography.hazmat.primitives.hashes.SHA1": (HASH, "SHA-1", ""),
    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES": (CIPHER, "3DES", ""),
    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4": (CIPHER, "RC4", ""),
    "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish": (CIPHER, "Blowfish", ""),
    "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES": (CIPHER, "3DES", ""),
    "cryptography.hazmat.decrepit.ciphers.algorithms.ARC4": (CIPHER, "RC4", ""),
    "cryptography.hazmat.decrepit.ciphers.algorithms.Blowfish": (CIPHER, "Blowfish", ""),
    # --- PyCryptodome (``Crypto`` or ``Cryptodome`` namespace) -------------------
    "Crypto.PublicKey.RSA.generate": (SIG, "RSA", "RSA key generated (sign or encrypt)"),
    "Crypto.PublicKey.RSA.construct": (SIG, "RSA", ""),
    "Crypto.PublicKey.RSA.import_key": (SIG, "RSA", "RSA key loaded"),
    "Crypto.PublicKey.RSA.importKey": (SIG, "RSA", "RSA key loaded"),
    "Crypto.PublicKey.ECC.generate": (SIG, "EC key", "EC key generated (ECDSA or ECDH)"),
    "Crypto.PublicKey.ECC.construct": (SIG, "EC key", ""),
    "Crypto.PublicKey.ECC.import_key": (SIG, "EC key", "EC key loaded"),
    "Crypto.PublicKey.DSA.generate": (SIG, "DSA", ""),
    "Crypto.PublicKey.DSA.construct": (SIG, "DSA", ""),
    "Crypto.PublicKey.DSA.import_key": (SIG, "DSA", ""),
    "Crypto.Cipher.PKCS1_OAEP.new": (KEX, "RSA-OAEP", "RSA encryption = key transport"),
    "Crypto.Cipher.PKCS1_v1_5.new": (KEX, "RSA PKCS#1 v1.5 encryption", "key transport"),
    "Crypto.Signature.pkcs1_15.new": (SIG, "RSA PKCS#1 v1.5 signature", ""),
    "Crypto.Signature.PKCS1_v1_5.new": (SIG, "RSA PKCS#1 v1.5 signature", ""),
    "Crypto.Signature.pss.new": (SIG, "RSA-PSS", ""),
    "Crypto.Signature.PKCS1_PSS.new": (SIG, "RSA-PSS", ""),
    "Crypto.Signature.DSS.new": (SIG, "DSA/ECDSA", ""),
    "Crypto.Signature.eddsa.new": (SIG, "EdDSA", ""),
    "Crypto.Protocol.DH.key_agreement": (KEX, "ECDH", ""),
    "Crypto.Cipher.DES.new": (CIPHER, "DES", ""),
    "Crypto.Cipher.DES3.new": (CIPHER, "3DES", ""),
    "Crypto.Cipher.ARC4.new": (CIPHER, "RC4", ""),
    "Crypto.Cipher.ARC2.new": (CIPHER, "RC2", ""),
    "Crypto.Cipher.Blowfish.new": (CIPHER, "Blowfish", ""),
    "Crypto.Hash.MD5.new": (HASH, "MD5", ""),
    "Crypto.Hash.SHA1.new": (HASH, "SHA-1", ""),
    "Crypto.Hash.SHA.new": (HASH, "SHA-1", ""),
    # --- standard library -----------------------------------------------------
    "hashlib.md5": (HASH, "MD5", ""),
    "hashlib.sha1": (HASH, "SHA-1", ""),
}

_PARAMIKO_KEYS = {
    "RSAKey": "RSA",
    "DSSKey": "DSA",
    "ECDSAKey": "ECDSA",
    "Ed25519Key": "Ed25519",
}
_OLD_TLS = {
    "ssl.PROTOCOL_TLSv1": "TLS 1.0",
    "ssl.PROTOCOL_TLSv1_1": "TLS 1.1",
    "ssl.PROTOCOL_SSLv2": "SSL 2.0",
    "ssl.PROTOCOL_SSLv3": "SSL 3.0",
    "ssl.TLSVersion.TLSv1": "TLS 1.0",
    "ssl.TLSVersion.TLSv1_1": "TLS 1.1",
    "ssl.TLSVersion.SSLv3": "SSL 3.0",
    "ssl.TLSVersion.MINIMUM_SUPPORTED": "the oldest version the local OpenSSL supports",
}
_JWT_FUNCS = {"jwt.encode", "jwt.decode", "jose.jwt.encode", "jose.jwt.decode"}
# Words around an MD5/SHA-1 call that usually mean "not a security use".
_NON_SECURITY = re.compile(
    r"cache|etag|checksum|fingerprint|dedup|md5sum|content_md5|content-md5|gravatar|"
    r"file_?hash|filename|cache_?key|hash_?key|bucket|shard|partition|uuid|git|"
    r"identicon|avatar|email|color|colour",
    re.I,
)
_PQ_NAME = re.compile(r"kyber|ml-?kem|dilithium|ml-?dsa|falcon|sphincs|slh-?dsa|frodo|hqc|mceliece")


def _jwt_alg(alg: str) -> tuple[str | None, str, Purpose, QuantumRisk] | None:
    """Map a JWT ``alg`` value to (rule, algorithm, purpose, quantum risk)."""
    a = alg.strip()
    if a.lower() == "none":
        return JWT, 'JWT alg "none" (unsigned)', Purpose.SIGNATURE, QuantumRisk.NONE
    if a[:2] in ("RS", "PS") and a[2:].isdigit():
        return SIG, f"JWT {a} (RSA signature)", Purpose.SIGNATURE, QuantumRisk.MEDIUM
    if a[:2] == "ES" and a[2:].rstrip("K").isdigit():
        return SIG, f"JWT {a} (ECDSA signature)", Purpose.SIGNATURE, QuantumRisk.MEDIUM
    if a == "EdDSA":
        return SIG, "JWT EdDSA signature", Purpose.SIGNATURE, QuantumRisk.MEDIUM
    if a[:2] == "HS" and a[2:].isdigit():
        # HMAC: symmetric, quantum-safe enough with a strong key. Inventory only.
        return None, f"JWT {a} (HMAC)", Purpose.SYMMETRIC, QuantumRisk.LOW
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self, lines: list[str], rel_path: str):
        self.lines = lines
        self.rel_path = rel_path
        self.aliases: dict[str, str] = {}
        self.hits: list[Hit] = []
        self.func_stack: list[str] = []
        self.imports_jwt = False

    # --- imports: build the alias table ------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            name = _norm(a.name)
            if a.asname:
                self.aliases[a.asname] = name
            else:
                top = name.split(".")[0]
                self.aliases[top] = top
            self._import_side_effects(name, node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = "." * node.level + _norm(node.module or "")
        for a in node.names:
            full = f"{mod}.{a.name}" if mod and not mod.endswith(".") else f"{mod}{a.name}"
            self.aliases[a.asname or a.name] = full
            self._import_side_effects(full, node)

    def _import_side_effects(self, name: str, node: ast.AST) -> None:
        if name in ("jwt", "jose", "jose.jwt") or name.startswith(("jwt.", "jose.")):
            self.imports_jwt = True
        if name.startswith("pqcrypto.") and _PQ_NAME.search(name.replace("_", "-")):
            self._hit(node, PQ, name.split(".")[-1], "py:pqcrypto-import", "pqcrypto package")

    # --- scope tracking for context words ----------------------------------
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.func_stack.append(node.name)
        self.generic_visit(node)
        self.func_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    # --- the interesting part ---------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        q = self.qual(node.func)
        if q:
            self._check_call(node, q)
        # old TLS constants passed as an argument, e.g. SSLContext(ssl.PROTOCOL_TLSv1)
        for arg in [*node.args, *(k.value for k in node.keywords)]:
            v = self.qual(arg)
            if v in _OLD_TLS and (v.startswith("ssl.PROTOCOL_") or self._is_min_kw(node, arg)):
                self._hit(arg, TLS, _OLD_TLS[v], "py:ssl-old-protocol", f"{v} used")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        v = self.qual(node.value)
        if v in _OLD_TLS:
            for t in node.targets:
                if isinstance(t, ast.Attribute) and t.attr == "minimum_version":
                    self._hit(node, TLS, _OLD_TLS[v], "py:ssl-minimum-version", f"minimum {v}")
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        # {"verify_signature": False} anywhere in a file that uses jwt/jose
        if self.imports_jwt:
            for k, v in zip(node.keys, node.values, strict=False):
                if (
                    _const(k) == "verify_signature"
                    and isinstance(v, ast.Constant)
                    and v.value is False
                ):
                    self._hit(
                        node,
                        JWT,
                        "JWT signature verification disabled",
                        "py:jwt-verify-signature-false",
                        "options verify_signature=False",
                    )
        self.generic_visit(node)

    def _is_min_kw(self, call: ast.Call, arg: ast.AST) -> bool:
        return any(
            k.value is arg and k.arg in ("minimum_version", "ssl_version") for k in call.keywords
        )

    def _check_call(self, node: ast.Call, q: str) -> None:
        if q in CALLS:
            rule, algo, note = CALLS[q]
            if rule == HASH:
                self._hash_hit(node, algo, f"py:{q}", note)
            else:
                if algo == "EC key":
                    curve = self._curve(node)
                    algo = f"EC key ({curve})" if curve else algo
                self._hit(node, rule, algo, f"py:{q}", note)
            return
        if q == f"{_ASYM}.padding.PKCS1v15":
            parent = getattr(node, "_parent_call", None)
            if parent in ("encrypt", "decrypt"):
                self._hit(node, KEX, "RSA PKCS#1 v1.5 encryption", f"py:{q}", "key transport")
            else:
                self._hit(node, SIG, "RSA PKCS#1 v1.5 signature", f"py:{q}", "")
            return
        if q == "hashlib.new" and node.args:
            name = (_const(node.args[0]) or "").lower().replace("-", "")
            if name in ("md5", "sha1"):
                self._hash_hit(node, "MD5" if name == "md5" else "SHA-1", "py:hashlib.new", "")
            return
        if q.startswith(("oqs.KeyEncapsulation", "oqs.Signature", "oqs.StatefulSignature")):
            alg = _const(node.args[0]) if node.args else None
            kem = q.startswith("oqs.KeyEncapsulation")
            self._hit(
                node,
                PQ,
                alg or ("liboqs KEM" if kem else "liboqs signature") + " (algorithm not literal)",
                f"py:{q}",
                "liboqs (Open Quantum Safe)",
                purpose=Purpose.KEY_EXCHANGE if kem else Purpose.SIGNATURE,
            )
            return
        if ".asymmetric.mlkem" in q or ".asymmetric.mldsa" in q:
            algo = "ML-KEM" if "mlkem" in q else "ML-DSA"
            self._hit(node, PQ, algo, f"py:{q}", "pyca/cryptography post-quantum API")
            return
        for cls, algo in _PARAMIKO_KEYS.items():
            parts = q.split(".")
            if cls in parts and ("paramiko" in parts or q.startswith(".")):
                if q.startswith(".") and "paramiko" not in self.rel_path:
                    continue
                self._hit(node, SIG, algo, f"py:paramiko.{cls}", "SSH key (paramiko)")
                return
        if q in _JWT_FUNCS:
            self._jwt_call(node, q)

    def _jwt_call(self, node: ast.Call, q: str) -> None:
        for kw in node.keywords:
            if (
                kw.arg == "algorithm"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is None
            ):
                # PyJWT: algorithm=None produces an unsigned token (alg "none")
                values = ["none"]
            elif kw.arg == "algorithm":
                values = [_const(kw.value)]
            elif kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                values = [_const(e) for e in kw.value.elts]
            elif (
                kw.arg == "verify"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is False
            ):
                self._hit(
                    node, JWT, "JWT signature verification disabled", f"py:{q}", "verify=False"
                )
                continue
            else:
                continue
            for alg in values:
                m = _jwt_alg(alg) if alg else None
                if m:
                    rule, algo, purpose, risk = m
                    self._hit(node, rule, algo, f"py:{q}", "", purpose=purpose, quantum_risk=risk)

    def _hash_hit(self, node: ast.Call, algo: str, detector: str, note: str) -> None:
        # sha1().digest_size only reads a constant; nothing is hashed.
        if not node.args and getattr(node, "_attr_parent", None) in (
            "digest_size",
            "block_size",
            "name",
        ):
            return
        for kw in node.keywords:
            if kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant):
                if kw.value.value is False:
                    # The developer declared it non-security, as our own HASH
                    # recommendation asks: list it in the inventory, no finding.
                    self._hit(
                        node,
                        None,
                        algo,
                        detector,
                        "usedforsecurity=False (declared non-security use)",
                        non_security=True,
                        purpose=Purpose.HASH,
                        quantum_risk=QuantumRisk.LOW,
                    )
                    return
        # the line, two lines either side, and the enclosing function names
        window = self.lines[max(0, node.lineno - 3) : node.lineno + 2]
        context = " ".join(window) + " " + " ".join(self.func_stack)
        m = _NON_SECURITY.search(context)
        if m:
            self._hit(
                node,
                HASH,
                algo,
                detector,
                f"context suggests a non-security use ('{m.group(0)}')",
                non_security=True,
            )
        else:
            self._hit(node, HASH, algo, detector, note)

    def _curve(self, node: ast.Call) -> str | None:
        for arg in [*node.args, *(k.value for k in node.keywords if k.arg == "curve")]:
            target = arg.func if isinstance(arg, ast.Call) else arg
            q = self.qual(target)
            if q and ".ec." in q:
                return q.rsplit(".", 1)[-1]
        return None

    def qual(self, node: ast.AST) -> str | None:
        """Fully qualified dotted name of ``node`` if it starts with an imported name."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self.qual(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _hit(self, node: ast.AST, rule, algo, detector, note, **kw) -> None:
        lineno = getattr(node, "lineno", 1)
        line = self.lines[lineno - 1] if 0 < lineno <= len(self.lines) else ""
        self.hits.append(Hit(rule, algo, detector, lineno, redact(line), note, **kw))


def _norm(module: str) -> str:
    """PyCryptodome installs as ``Cryptodome`` or ``Crypto``; treat both the same."""
    if module == "Cryptodome" or module.startswith("Cryptodome."):
        return "Crypto" + module[len("Cryptodome") :]
    return module


def _const(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _mark_parent_calls(tree: ast.AST) -> None:
    """Remember, for each call, the method name of the call it is an argument of.

    Used to tell ``key.encrypt(data, padding.PKCS1v15())`` (key transport) from
    ``key.sign(data, padding.PKCS1v15(), ...)`` (signature).
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            node.value._attr_parent = node.attr  # type: ignore[attr-defined]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            for arg in [*node.args, *(k.value for k in node.keywords)]:
                if isinstance(arg, ast.Call):
                    arg._parent_call = node.func.attr  # type: ignore[attr-defined]


def detect_python(text: str, rel_path: str = "") -> list[Hit]:
    """Hits in one Python file. Raises SyntaxError for files that do not parse."""
    tree = ast.parse(text)
    _mark_parent_calls(tree)
    v = _Visitor(text.splitlines(), rel_path)
    v.visit(tree)
    return _dedupe(v.hits)


def _dedupe(hits: list[Hit]) -> list[Hit]:
    seen, out = set(), []
    for h in hits:
        key = (h.rule_id, h.algorithm, h.line)
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out
