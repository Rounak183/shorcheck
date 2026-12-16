"""The inventory data model.

    Asset ──> CryptoUse ──> Evidence
      │
      └── Owner
    Finding ──> Asset, Owner, Evidence (always at least one)

Design rules that the model enforces or makes easy:

* every finding carries the evidence it was derived from (method, timestamp,
  raw result), so a reviewer can re-check it without trusting the tool;
* every asset and finding names an owner: who can actually change it;
* we only record metadata (algorithms, sizes, names, dates), never secret values.

The JSON output is ``dataclasses.asdict`` of :class:`ScanResult`; it is the
source for the CycloneDX CBOM (:mod:`shorcheck.cbom`) and SARIF outputs.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now() -> str:
    """ISO-8601 UTC timestamp with second precision, e.g. ``2026-12-14T10:00:00Z``."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class AssetType(str, Enum):
    ENDPOINT = "endpoint"  # a host:port speaking a protocol (TLS, SSH)
    HOST = "host"
    LINK = "link"  # a network path between two systems
    KEY = "key"  # a key held somewhere (KMS key, SSH host key, ...)
    CERTIFICATE = "certificate"
    DNS_ZONE = "dns-zone"
    REPOSITORY = "repository"  # a source code repository (local folder or git URL)
    SOURCE_FILE = "source-file"  # one file inside a repository
    CLOUD_PROJECT = "cloud-project"  # a cloud project / account that was inventoried
    TLS_POLICY = "tls-policy"  # a cloud TLS policy (e.g. a GCP SSL policy)
    LB_FRONTEND = "lb-frontend"  # a load balancer frontend (forwarding rule + proxy)
    DATABASE = "database"  # a managed database instance
    STORAGE = "storage"  # an object store bucket or a managed table (S3, DynamoDB)


class Purpose(str, Enum):
    KEY_EXCHANGE = "key-exchange"
    SIGNATURE = "signature"
    CERTIFICATE = "certificate"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    PROTOCOL = "protocol"
    KEY_MATERIAL = "key-material"  # a private key stored somewhere it should not be
    LIBRARY = "library"  # a dependency that provides cryptography (not a use of it)


class QuantumRisk(str, Enum):
    """How exposed a use of cryptography is to a cryptographically relevant quantum computer.

    * HIGH:   classical key exchange (RSA, ECDH, DH). Traffic recorded today can be
              decrypted later ("harvest now, decrypt later"), so it is urgent now.
    * MEDIUM: classical signatures and certificates (RSA, ECDSA, EdDSA). Forging
              needs a quantum computer at the time of the attack, so there is time,
              but long-lived roots and firmware keys need planning.
    * LOW:    symmetric crypto and hashes (AES, SHA-2, HMAC). Grover only halves the
              effective strength; 256-bit keys stay fine.
    * NONE:   already post-quantum or hybrid (e.g. X25519MLKEM768, ML-DSA).
    """

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["critical", "high", "medium", "low", "info"].index(self.value)


class OwnerKind(str, Enum):
    PROVIDER = "provider"  # a cloud/CDN/SaaS provider controls the setting
    TEAM = "team"  # a team of ours can change it
    UNKNOWN = "unknown"


@dataclass
class Owner:
    kind: OwnerKind
    name: str
    note: str = ""


@dataclass
class Evidence:
    """How we know something: what we ran, when, and what came back.

    ``command`` is a human-reproducible equivalent (often an ``openssl`` or
    ``dig`` command line) so an auditor can repeat the check by hand.
    ``result`` holds the raw-ish result: parsed fields plus raw bytes in hex where
    the method is a hand-built protocol exchange.
    """

    method: str
    target: str
    timestamp: str
    result: dict[str, Any]
    command: str = ""
    ok: bool = True  # False when the check itself could not be completed
    error: str = ""


@dataclass
class CryptoUse:
    algorithm: str
    purpose: Purpose
    protocol: str = ""
    key_size: int | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    quantum_risk: QuantumRisk = QuantumRisk.LOW
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class Asset:
    id: str
    type: AssetType
    name: str
    owner: Owner
    crypto_uses: list[CryptoUse] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    quantum_risk: QuantumRisk
    asset_id: str
    owner: Owner
    description: str
    recommendation: str
    evidence: list[Evidence]
    # Extra context, e.g. for code findings: repo, path, lines, code_kind ("test", ...).
    properties: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.evidence:
            raise ValueError(f"finding {self.rule_id} on {self.asset_id} has no evidence")


@dataclass
class ScanResult:
    tool: str
    version: str
    started_at: str
    finished_at: str
    targets: list[str]
    environment: dict[str, Any] = field(default_factory=dict)
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _plain(dataclasses.asdict(self))

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)


def _plain(obj: Any) -> Any:
    """Turn enums into their string values so the dict is JSON-serialisable."""
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, dict):
        return {k: _plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_plain(v) for v in obj]
    return obj
