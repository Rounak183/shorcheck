"""A *hit* is one place in one file where a detector saw a use of cryptography.

Detectors only produce hits; :mod:`shorcheck.codescan.rules` turns hits into
inventory items (``CryptoUse``) and findings. Keeping the two apart means a
detector never decides severity, and the rule texts live in one place.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..model import Purpose, QuantumRisk

# Rule ids for code findings (texts and severities are in rules.py).
KEX = "PQC-CODE-KEX-001"  # classical key agreement / key transport (RSA, ECDH, DH)
SIG = "PQC-CODE-SIG-001"  # classical signatures and keys (RSA, ECDSA, EdDSA, DSA)
PQ = "PQC-CODE-PQ-001"  # post-quantum algorithm in use (good news)
HASH = "HYG-CODE-HASH-001"  # MD5 / SHA-1
TLS = "HYG-CODE-TLS-001"  # TLS below 1.2 allowed
JWT = "HYG-CODE-JWT-001"  # JWT alg "none" or signature verification switched off
CIPHER = "HYG-CODE-CIPHER-001"  # DES / 3DES / RC4 / Blowfish
DB = "HYG-CODE-DB-001"  # database connection with TLS disabled or optional
SECRET = "HYG-SECRET-001"  # private key committed to the repository
DEP = "HYG-DEP-001"  # crypto dependency that is unmaintained or deprecated
DEP_TLS = "PQC-DEP-TLS-001"  # TLS stack too old for hybrid post-quantum key exchange
S3_TLS = "HYG-CODE-S3-001"  # Terraform S3 buckets without a TLS-only bucket policy

# What each rule means for the inventory entry (CryptoUse) it creates.
PURPOSE = {
    KEX: Purpose.KEY_EXCHANGE,
    SIG: Purpose.SIGNATURE,
    PQ: Purpose.KEY_EXCHANGE,  # overridden per hit for ML-DSA etc.
    HASH: Purpose.HASH,
    TLS: Purpose.PROTOCOL,
    JWT: Purpose.SIGNATURE,
    CIPHER: Purpose.SYMMETRIC,
    DB: Purpose.PROTOCOL,
    SECRET: Purpose.KEY_MATERIAL,
    DEP: Purpose.LIBRARY,
    DEP_TLS: Purpose.LIBRARY,
    S3_TLS: Purpose.PROTOCOL,
}
QUANTUM = {
    KEX: QuantumRisk.HIGH,
    SIG: QuantumRisk.MEDIUM,
    PQ: QuantumRisk.NONE,
    HASH: QuantumRisk.LOW,
    TLS: QuantumRisk.HIGH,  # TLS < 1.2 can never carry post-quantum key exchange
    JWT: QuantumRisk.NONE,
    CIPHER: QuantumRisk.LOW,
    DB: QuantumRisk.NONE,
    SECRET: QuantumRisk.NONE,
    DEP: QuantumRisk.NONE,
    DEP_TLS: QuantumRisk.HIGH,
    S3_TLS: QuantumRisk.NONE,
}


@dataclass
class Hit:
    """One detector match.

    ``rule_id`` may be ``None`` for an inventory-only entry (e.g. a JWT signed
    with HS256: worth listing, but not a finding).
    ``snippet`` must already be redacted (see :mod:`.redact`).
    """

    rule_id: str | None
    algorithm: str
    detector: str  # e.g. "py:cryptography.ec.ECDH"
    line: int
    snippet: str
    note: str = ""
    non_security: bool = False  # e.g. md5(usedforsecurity=False), cache keys
    transitive: bool = False  # a dependency seen only in a lockfile (or go.mod indirect)
    purpose: Purpose | None = None  # default: PURPOSE[rule_id]
    quantum_risk: QuantumRisk | None = None  # default: QUANTUM[rule_id]

    def get_purpose(self) -> Purpose:
        return self.purpose or PURPOSE.get(self.rule_id or "", Purpose.SYMMETRIC)

    def get_quantum_risk(self) -> QuantumRisk:
        return self.quantum_risk or QUANTUM.get(self.rule_id or "", QuantumRisk.LOW)
