"""Code rules: what each code finding means and what to do about it.

Same two families and risk classes as the endpoint rules in
:mod:`shorcheck.rules`: ``PQC-*`` for quantum exposure, ``HYG-*`` for classical
hygiene. One finding is made per (rule, file); every matching line in that file
is one piece of evidence, so the finding count stays readable on big repos.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..model import QuantumRisk, Severity
from .hits import CIPHER, DB, DEP, DEP_TLS, HASH, JWT, KEX, PQ, S3_TLS, SECRET, SIG, TLS


@dataclass(frozen=True)
class CodeRule:
    rule_id: str
    title: str  # "{algos}" is replaced by the algorithms seen in the file
    severity: Severity
    quantum_risk: QuantumRisk
    description: str
    recommendation: str


CODE_RULES: dict[str, CodeRule] = {
    r.rule_id: r
    for r in [
        CodeRule(
            KEX,
            "Classical key agreement or key transport in code: {algos}",
            Severity.HIGH,
            QuantumRisk.HIGH,
            "The code agrees on or transports keys with RSA, ECDH or finite-field "
            "Diffie-Hellman. Data protected with keys agreed this way today can be "
            "recorded and decrypted later by a quantum computer running Shor's "
            "algorithm (harvest now, decrypt later).",
            "Find out what the agreed key protects and for how long it must stay "
            "secret. Move to a hybrid key exchange (X25519 + ML-KEM-768, FIPS 203): in "
            "TLS by upgrading the library (OpenSSL >= 3.5, Go >= 1.24, recent "
            "BoringSSL/AWS-LC) rather than writing your own; for custom protocols via a "
            'vetted ML-KEM implementation (in Java: javax.crypto.KEM "ML-KEM" from JDK 24, '
            "or BouncyCastle).",
        ),
        CodeRule(
            SIG,
            "Classical signatures or keys in code: {algos}",
            Severity.LOW,
            QuantumRisk.MEDIUM,
            "The code creates, loads or uses RSA, ECDSA, EdDSA or DSA keys or "
            "signatures. Forging them needs a quantum computer at the time of the "
            "attack, so this is less urgent than key exchange, but long-lived keys "
            "(code signing, roots, tokens with long lifetimes) need a migration plan.",
            "Inventory where these keys live and how long they are trusted. Keep the "
            "algorithm configurable (crypto agility) so you can move to ML-DSA (FIPS 204) "
            "or SLH-DSA (FIPS 205) once your libraries and peers support it.",
        ),
        CodeRule(
            PQ,
            "Post-quantum algorithm in use: {algos}",
            Severity.INFO,
            QuantumRisk.NONE,
            "The code uses a post-quantum (or hybrid) algorithm. Good news; listed so "
            "the inventory shows where migration has already happened.",
            "Prefer NIST-standardised names and parameter sets (ML-KEM-768, ML-DSA-65) "
            "and hybrid modes for key exchange while the ecosystem matures.",
        ),
        CodeRule(
            HASH,
            "Weak hash function: {algos}",
            Severity.MEDIUM,
            QuantumRisk.LOW,
            "MD5 and SHA-1 are broken for collision resistance. That matters for "
            "signatures, certificates, integrity checks against an attacker and "
            "password storage; it does not matter for cache keys or non-adversarial "
            "checksums.",
            "If the hash protects against an attacker, use SHA-256 or SHA-3 (and a real "
            "password hash such as Argon2 or scrypt for passwords). If it is not a "
            "security use, say so in code: hashlib.md5(..., usedforsecurity=False).",
        ),
        CodeRule(
            TLS,
            "TLS below 1.2 allowed in code or config: {algos}",
            Severity.HIGH,
            QuantumRisk.HIGH,
            "The code or configuration allows SSL 3.0, TLS 1.0 or TLS 1.1. These are "
            "deprecated (RFC 8996) and cannot carry post-quantum key exchange, which "
            "exists only in TLS 1.3.",
            "Set the minimum version to TLS 1.2, better TLS 1.3 where clients allow.",
        ),
        CodeRule(
            JWT,
            "JWT accepted without a valid signature: {algos}",
            Severity.HIGH,
            QuantumRisk.NONE,
            "The code issues or accepts JSON Web Tokens with alg 'none', or decodes "
            "them with signature verification switched off. Anyone can then forge a "
            "token. Not a quantum issue: it is broken today.",
            "Always verify signatures and pass an explicit allow-list of algorithms to "
            "decode (never 'none'). If the code only reads an untrusted token's claims "
            "for display or routing, make sure nothing trusts those claims.",
        ),
        CodeRule(
            CIPHER,
            "Legacy cipher or mode: {algos}",
            Severity.MEDIUM,
            QuantumRisk.LOW,
            "DES, 3DES (64-bit blocks, Sweet32), RC4 (biased keystream) and Blowfish are "
            "broken or deprecated classically. ECB mode leaks patterns: equal plaintext "
            'blocks give equal ciphertext blocks (in Java, Cipher.getInstance("AES") is '
            "AES/ECB).",
            "Use AES-256-GCM or ChaCha20-Poly1305 (always name the mode, e.g. "
            '"AES/GCM/NoPadding"). AES-256 also keeps a comfortable '
            "margin against Grover's algorithm.",
        ),
        CodeRule(
            DB,
            "Database connection without enforced TLS: {algos}",
            Severity.MEDIUM,
            QuantumRisk.NONE,
            "The connection string disables TLS or makes it optional. With 'prefer' or "
            "'allow' an attacker in the network path can downgrade to plaintext, and the "
            "server certificate is not checked.",
            "Use sslmode=verify-full (PostgreSQL) or ssl-mode=VERIFY_IDENTITY (MySQL) for "
            "anything outside a local dev setup, and enforce TLS on the server side too.",
        ),
        CodeRule(
            SECRET,
            "Private key committed to the repository: {algos}",
            Severity.HIGH,
            QuantumRisk.NONE,
            "A PEM private key is stored in the repository. Everyone with read access "
            "(and every fork and clone) has it. The report shows only the key type, "
            "never the key.",
            "If the key is real: revoke and rotate it, then remove it from the history. "
            "If it is a test key, move it under a test folder or mark it clearly so it is "
            "never used outside tests.",
        ),
        CodeRule(
            DEP,
            "Crypto dependency to replace: {algos}",
            Severity.MEDIUM,
            QuantumRisk.NONE,
            "The repository depends on a cryptography library that is no longer "
            "maintained or has been superseded, so security fixes (and post-quantum "
            "algorithms) will not arrive through it.",
            "Move to the replacement named in the finding, then check the lockfile that no "
            "other dependency still pulls the old package in.",
        ),
        CodeRule(
            DEP_TLS,
            "TLS stack without post-quantum key exchange by default: {algos}",
            Severity.MEDIUM,
            QuantumRisk.HIGH,
            "The Go version in go.mod predates Go 1.24, the first release whose crypto/tls "
            "offers the hybrid post-quantum key exchange X25519MLKEM768 by default. Built "
            "with it, TLS clients and servers in this module agree on keys classically, so "
            "recorded traffic can be decrypted later. go.mod states the minimum version; "
            "check which Go actually builds the binary.",
            "Build with Go 1.24 or later (raise the go or toolchain line in go.mod) and leave "
            "tls.Config.CurvePreferences unset, or include tls.X25519MLKEM768 in it.",
        ),
        CodeRule(
            S3_TLS,
            "S3 bucket without a TLS-only policy in Terraform: {algos}",
            Severity.MEDIUM,
            QuantumRisk.NONE,
            "The Terraform in this repository creates S3 buckets, but no bucket policy "
            "anywhere in it denies requests without TLS (aws:SecureTransport). Without one, "
            "S3 also answers plain-HTTP requests, and that data is not encrypted in transit. "
            "The policy may live in another repository: 'shorcheck aws' reads the live "
            "bucket policy and settles it.",
            "Attach an aws_s3_bucket_policy with a Deny statement for "
            'condition { test = "Bool", variable = "aws:SecureTransport", values = ["false"] }, '
            'and optionally a NumericLessThan on "s3:TlsVersion" with ["1.2"].',
        ),
    ]
}
