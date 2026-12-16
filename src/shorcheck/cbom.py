"""CycloneDX 1.6 CBOM (cryptography bill of materials) for code and endpoint scans.

What goes where:

* every distinct algorithm becomes one ``cryptographic-asset`` component
  (``assetType: algorithm``) with its primitive, parameter set, curve, padding,
  crypto functions and NIST quantum security level where they are known; every
  place it was seen is an ``evidence.occurrences`` entry (file and line for code,
  ``tls://host:port`` for endpoints);
* TLS, SSH and DNSSEC endpoints become ``protocol`` components (with version,
  cipher suites and references to the algorithms they use), certificates become
  ``certificate`` components with a ``related-crypto-material`` public key;
* private keys found in code become ``related-crypto-material`` components of
  type ``private-key``: path and key type only, never the key;
* scanned repositories are ``application`` components and endpoints are
  ``services``; ``dependencies`` link them to the crypto they use.

shorcheck-specific facts (quantum risk, the original detector labels, test code)
are ``properties`` named ``shorcheck:*``. Findings are not part of the CBOM: they
are in the JSON and SARIF outputs. Test code is left out unless ``include_tests``.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .model import Asset, AssetType, CryptoUse, Purpose, QuantumRisk, ScanResult

SPEC_VERSION = "1.6"
_RISK_ORDER = ["none", "low", "medium", "high"]


@dataclass
class Algo:
    """A normalised algorithm: what goes into ``algorithmProperties``."""

    name: str
    primitive: str
    parameter_set: str | None = None
    curve: str | None = None
    padding: str | None = None
    mode: str | None = None
    functions: list[str] = field(default_factory=list)
    classical_level: int | None = None
    nist_quantum_level: int | None = None
    oid: str | None = None

    def properties(self) -> dict[str, Any]:
        p: dict[str, Any] = {"primitive": self.primitive}
        if self.parameter_set:
            p["parameterSetIdentifier"] = self.parameter_set
        if self.curve:
            p["curve"] = self.curve
        if self.mode:
            p["mode"] = self.mode
        if self.padding:
            p["padding"] = self.padding
        if self.functions:
            p["cryptoFunctions"] = self.functions
        if self.classical_level is not None:
            p["classicalSecurityLevel"] = self.classical_level
        if self.nist_quantum_level is not None:
            p["nistQuantumSecurityLevel"] = self.nist_quantum_level
        return p


# --------------------------------------------------------------------------- algorithms

_CURVES = {
    "256": ("P-256", "secp256r1", 128),
    "384": ("P-384", "secp384r1", 192),
    "521": ("P-521", "secp521r1", 256),
    "512": ("P-521", "secp521r1", 256),  # ES512 uses P-521
}
_ML_KEM_LEVEL = {"512": 1, "768": 3, "1024": 5}
_ML_DSA_LEVEL = {"44": 2, "65": 3, "87": 5}
_RSA_LEVEL = {1024: 80, 2048: 112, 3072: 128, 4096: 152, 7680: 192, 15360: 256}

# Labels that describe a missing or switched-off protection, not a crypto asset.
_NOT_AN_ASSET = re.compile(r'alg "none"|verification disabled|^sslmode=|^unsupported_', re.I)


def _rsa(name: str, key_size: int | None, **kw) -> Algo:
    level = _RSA_LEVEL.get(key_size or 0)
    full = f"{name}-{key_size}" if key_size and name == "RSA" else name
    return Algo(
        full,
        kw.pop("primitive", "signature"),
        parameter_set=str(key_size) if key_size else None,
        classical_level=level,
        nist_quantum_level=0,
        **kw,
    )


def _ecdsa(bits: str | None, hash_bits: str | None = None) -> Algo:
    curve = _CURVES.get(bits or "")
    name = "ECDSA" + (f"-{curve[0]}" if curve else "") + (f"-SHA{hash_bits}" if hash_bits else "")
    return Algo(
        name,
        "signature",
        curve=curve[1] if curve else None,
        functions=["sign", "verify"],
        classical_level=curve[2] if curve else None,
        nist_quantum_level=0,
    )


def _ecdh(bits: str | None) -> Algo:
    curve = _CURVES.get(bits or "")
    return Algo(
        "ECDH" + (f"-{curve[0]}" if curve else ""),
        "key-agree",
        curve=curve[1] if curve else None,
        functions=["keygen", "keyderive"],
        classical_level=curve[2] if curve else None,
        nist_quantum_level=0,
    )


def classify(use: CryptoUse) -> Algo | None:
    """Map a crypto use (detector label, protocol name, ...) to a normalised algorithm.

    Returns ``None`` for labels that are not an algorithm (a switched-off check,
    a protocol version: those are handled as protocols). Unknown labels become an
    algorithm named after the label with a primitive guessed from the purpose, so
    nothing that was found is dropped.
    """
    label = use.algorithm.strip()
    low = label.lower()
    p = use.purpose
    size = use.key_size
    params = use.parameters or {}

    if _NOT_AN_ASSET.search(label) or p == Purpose.PROTOCOL:
        return None

    # --- post-quantum and hybrid key exchange
    if low.startswith("liboqs"):
        # liboqs with the algorithm name in a variable: post-quantum, exact one unknown.
        if "kem" in low:
            return Algo(label, "kem", functions=["encapsulate", "decapsulate"])
        return Algo(label, "signature", functions=["sign", "verify"])
    if low.startswith("x25519mlkem768"):
        return Algo(
            "X25519MLKEM768",
            "kem",
            parameter_set="768",
            functions=["keygen", "encapsulate", "decapsulate"],
            nist_quantum_level=3,
        )
    if low.startswith("mlkem768x25519"):
        return Algo(
            "mlkem768x25519-sha256",
            "kem",
            parameter_set="768",
            functions=["keygen", "encapsulate", "decapsulate"],
            nist_quantum_level=3,
        )
    if low.startswith("sntrup761x25519"):
        return Algo("sntrup761x25519-sha512", "kem", functions=["encapsulate", "decapsulate"])
    m = re.search(r"ml[-_]?kem[-_]?(512|768|1024)", low)
    if m:
        return Algo(
            f"ML-KEM-{m.group(1)}",
            "kem",
            parameter_set=m.group(1),
            functions=["keygen", "encapsulate", "decapsulate"],
            nist_quantum_level=_ML_KEM_LEVEL[m.group(1)],
            oid={"512": "2.16.840.1.101.3.4.4.1", "768": "2.16.840.1.101.3.4.4.2"}.get(
                m.group(1), "2.16.840.1.101.3.4.4.3"
            ),
        )
    if re.search(r"\bml[-_]?kem\b", low):
        return Algo("ML-KEM", "kem", functions=["encapsulate", "decapsulate"])
    m = re.search(r"ml[-_]?dsa[-_]?(44|65|87)", low)
    if m:
        return Algo(
            f"ML-DSA-{m.group(1)}",
            "signature",
            parameter_set=m.group(1),
            functions=["keygen", "sign", "verify"],
            nist_quantum_level=_ML_DSA_LEVEL[m.group(1)],
            oid={"44": "2.16.840.1.101.3.4.3.17", "65": "2.16.840.1.101.3.4.3.18"}.get(
                m.group(1), "2.16.840.1.101.3.4.3.19"
            ),
        )
    if re.search(r"slh[-_]?dsa|sphincs", low):
        return Algo("SLH-DSA", "signature", functions=["sign", "verify"])
    if "xwing" in low:
        return Algo("X-Wing", "kem", functions=["encapsulate", "decapsulate"], nist_quantum_level=3)

    # --- key material (private keys committed to a repository): the key's algorithm
    if p == Purpose.KEY_MATERIAL:
        kind = label.replace(" private key", "").strip()
        if kind.upper() == "RSA":
            return _rsa("RSA", size)
        if kind.upper() == "EC":
            return Algo("EC", "signature", nist_quantum_level=0)
        if kind.upper() == "DSA":
            return Algo("DSA", "signature", nist_quantum_level=0)
        return None  # OpenSSH / PKCS#8: the type is inside the key, which we never read

    # --- JWT / JWS / JWE algorithm names
    m = re.match(r"jwt (rs|ps|es|hs)(256|384|512)", low)
    if m:
        fam, bits = m.groups()
        if fam == "rs":
            return _rsa(f"RSA-SHA{bits}", None, padding="pkcs1v15", functions=["sign", "verify"])
        if fam == "ps":
            return _rsa(f"RSASSA-PSS-SHA{bits}", None, functions=["sign", "verify"])
        if fam == "es":
            return _ecdsa(bits, bits)
        return Algo(f"HMAC-SHA{bits}", "mac", functions=["tag"])
    if re.match(r"jwt (ed25519|eddsa)", low):
        return Algo(
            "Ed25519",
            "signature",
            curve="Ed25519",
            functions=["sign", "verify"],
            classical_level=128,
            nist_quantum_level=0,
        )
    m = re.match(r"jwe (ecdh-es(\+a(128|192|256)kw)?|rsa-oaep(-256)?)", low)
    if m:
        if m.group(1).startswith("ecdh"):
            return _ecdh(None)
        return _rsa(
            "RSA-OAEP" + ("-SHA256" if m.group(4) else ""),
            None,
            primitive="pke",
            padding="oaep",
            functions=["encrypt", "decrypt"],
        )

    # --- SSH algorithm names
    if low.startswith(("curve25519-sha256", "x25519")) or low == "x25519 (webcrypto)":
        return Algo(
            "X25519",
            "key-agree",
            curve="Curve25519",
            functions=["keygen", "keyderive"],
            classical_level=128,
            nist_quantum_level=0,
        )
    m = re.fullmatch(r"(?:secp|prime)(256|384|521)[rv]1", low)
    if m and p == Purpose.KEY_EXCHANGE:
        return _ecdh(m.group(1))
    m = re.match(r"ecdh-sha2-nistp(256|384|521)", low)
    if m:
        return _ecdh(m.group(1))
    if low.startswith("diffie-hellman-group"):
        grp = re.search(r"group(\d+)", low)
        return Algo(
            "FFDH" + (f"-group{grp.group(1)}" if grp else ""),
            "key-agree",
            parameter_set=f"group{grp.group(1)}" if grp else None,
            functions=["keyderive"],
            nist_quantum_level=0,
        )
    m = re.match(r"ecdsa-sha2-nistp(256|384|521)", low)
    if m:
        return _ecdsa(m.group(1), {"256": "256", "384": "384", "521": "512"}[m.group(1)])
    if low in ("ssh-ed25519", "ed25519", "ed25519 (webcrypto)") or low.startswith("ssh-ed25519"):
        return Algo(
            "Ed25519",
            "signature",
            curve="Ed25519",
            functions=["sign", "verify"],
            classical_level=128,
            nist_quantum_level=0,
        )
    m = re.match(r"rsa-sha2-(256|512)", low)
    if m:
        return _rsa(f"RSA-SHA{m.group(1)}", None, padding="pkcs1v15", functions=["sign", "verify"])
    if low == "ssh-rsa":
        return _rsa("RSA-SHA1", None, padding="pkcs1v15", functions=["sign", "verify"])
    if low == "ssh-dss":
        return Algo("DSA", "signature", nist_quantum_level=0)

    # --- DNSSEC algorithm mnemonics
    m = re.match(r"ecdsap(256|384)sha(256|384)", low)
    if m:
        return _ecdsa(m.group(1), m.group(2))
    m = re.match(r"rsasha(1|256|512)", low)
    if m:
        return _rsa(f"RSA-SHA{m.group(1)}", None, padding="pkcs1v15", functions=["sign", "verify"])
    if low in ("ed448",):
        return Algo("Ed448", "signature", curve="Ed448", nist_quantum_level=0)

    # --- X.509 signature algorithms and public keys
    m = re.match(r"ecdsa-with-sha(\d+)", low)
    if m:
        return _ecdsa(None, m.group(1))
    m = re.match(r"sha(\d+)withrsaencryption", low)
    if m:
        return _rsa(f"RSA-SHA{m.group(1)}", None, padding="pkcs1v15", functions=["sign", "verify"])
    if low in ("rsassa-pss", "rsassapss"):
        return _rsa("RSASSA-PSS", None, functions=["sign", "verify"])

    # --- Cloud KMS labels (see shorcheck.gcp.collectors.kms_algorithm)
    m = re.match(r"rsa-(\d{4}) (decryption|signing)", low)
    if m:
        bits = int(m.group(1))
        if m.group(2) == "decryption":
            return _rsa("RSA", bits, primitive="pke", padding="oaep", functions=["decrypt"])
        return _rsa("RSA", bits, functions=["sign"])
    m = re.match(r"ecdsa (p256|p384|secp256k1) signing", low)
    if m:
        if m.group(1) == "secp256k1":
            return Algo("ECDSA-secp256k1", "signature", curve="secp256k1", nist_quantum_level=0)
        return _ecdsa(m.group(1)[1:])
    if low == "ed25519 signing":
        return Algo(
            "Ed25519",
            "signature",
            curve="Ed25519",
            functions=["sign", "verify"],
            classical_level=128,
            nist_quantum_level=0,
        )
    m = re.match(r"hmac-sha(\d+)", low)
    if m:
        return Algo(f"HMAC-SHA{m.group(1)}", "mac", functions=["tag"])

    # --- generic names from code detectors
    if low.startswith("rsa key transport"):
        # TLS 1.2 TLS_RSA_* suites: the client encrypts the secret with PKCS#1 v1.5.
        return _rsa(
            "RSAES-PKCS1-v1_5",
            None,
            primitive="pke",
            padding="pkcs1v15",
            functions=["encrypt", "decrypt"],
        )
    if "rsa encryption" in low:
        return _rsa("RSAES", None, primitive="pke", functions=["encrypt", "decrypt"])
    if low.startswith("rsa pkcs#1 v1.5 encryption"):
        return _rsa(
            "RSAES-PKCS1-v1_5",
            None,
            primitive="pke",
            padding="pkcs1v15",
            functions=["encrypt", "decrypt"],
        )
    if low.startswith("rsa pkcs#1 v1.5 signature"):
        return _rsa("RSASSA-PKCS1-v1_5", None, padding="pkcs1v15", functions=["sign", "verify"])
    if low.startswith("rsa-oaep"):
        return _rsa(
            "RSA-OAEP", None, primitive="pke", padding="oaep", functions=["encrypt", "decrypt"]
        )
    if low.startswith("rsa-pss"):
        return _rsa("RSASSA-PSS", None, functions=["sign", "verify"])
    if low == "rsa" or low.startswith("rsa ("):
        if p == Purpose.KEY_EXCHANGE:
            return _rsa("RSAES", None, primitive="pke", functions=["encrypt", "decrypt"])
        return _rsa("RSA", size)
    if low.startswith("ecdh"):
        m = re.search(r"(?:prime|secp|p-?)(256|384|521)", low)
        return _ecdh(m.group(1) if m else None)
    if low.startswith("ec key") or (low == "ecdsa" and p == Purpose.CERTIFICATE):
        m = re.search(r"(?:secp|prime|p-?)(256|384|521)", low + " " + str(params.get("curve", "")))
        bits = m.group(1) if m else (str(size) if size in (256, 384, 521) else None)
        return _ecdsa(bits)
    if low.startswith("ecdsa"):
        return _ecdsa(None)
    if low.startswith("dh (finite field)") or low == "dh":
        return Algo("FFDH", "key-agree", functions=["keyderive"], nist_quantum_level=0)
    if low.startswith("dsa"):
        return Algo("DSA", "signature", nist_quantum_level=0)

    # --- hashes and symmetric ciphers
    if low in ("md5",):
        return Algo("MD5", "hash", functions=["digest"], nist_quantum_level=0)
    if low in ("sha-1", "sha1"):
        return Algo("SHA-1", "hash", functions=["digest"], nist_quantum_level=0)
    m = re.match(r"aes-(128|192|256)(?:-(gcm|cbc|ctr|ccm))?", low)
    if m:
        bits, mode = m.groups()
        return Algo(
            label.upper().replace("AES-", "AES-"),
            "ae" if mode in ("gcm", "ccm") else "block-cipher",
            parameter_set=bits,
            mode=mode,
            functions=["encrypt", "decrypt"],
            classical_level=int(bits),
            nist_quantum_level={"128": 1, "192": 3, "256": 5}[bits],
        )
    if low.startswith("chacha20"):
        return Algo(
            "ChaCha20-Poly1305",
            "ae",
            parameter_set="256",
            functions=["encrypt", "decrypt"],
            classical_level=256,
        )
    if low in ("3des", "des-ede3-cbc", "des-cbc3-sha") or "3des" in low and p == Purpose.SYMMETRIC:
        return Algo(
            "3DES",
            "block-cipher",
            parameter_set="168",
            classical_level=112,
            functions=["encrypt", "decrypt"],
            nist_quantum_level=0,
        )
    if low.startswith("rc4"):
        return Algo("RC4", "stream-cipher", nist_quantum_level=0)

    # --- anything else: keep it, primitive guessed from the purpose
    primitive = {
        Purpose.KEY_EXCHANGE: "key-agree",
        Purpose.SIGNATURE: "signature",
        Purpose.CERTIFICATE: "signature",
        Purpose.HASH: "hash",
        Purpose.SYMMETRIC: "other",
    }.get(p, "unknown")
    return Algo(label, primitive)


# --------------------------------------------------------------------------- protocols

_TLS_VERSION = re.compile(r"(?:tls|ssl)\s*v?_?(\d)(?:[._](\d))?(?!\d)", re.I)
# Labels that describe a configuration (a list or policy), not one algorithm.
_CONFIG = re.compile(
    r"\bwithout\b|\(no x25519mlkem768\)|kexalgorithms|hostkeyalgorithms|legacy cipher|"
    r"\bprofile\b|securitypolicy|curve list|^tls groups",
    re.I,
)


def _tls_versions(label: str) -> list[str]:
    """``TLSv1, TLSv1.1`` -> ["1.0", "1.1"]; ``TLS_1_0`` -> ["1.0"]; ``SSLv3`` -> ["SSL 3.0"]."""
    out = []
    for m in _TLS_VERSION.finditer(label):
        major, minor = m.group(1), m.group(2) or "0"
        is_ssl = m.group(0).lower().startswith("ssl")
        out.append(f"SSL {major}.{minor}" if is_ssl else f"{major}.{minor}")
    return out


class _Bom:
    def __init__(self, include_tests: bool) -> None:
        self.include_tests = include_tests
        self.components: dict[str, dict[str, Any]] = {}
        self.services: list[dict[str, Any]] = []
        self.deps: dict[str, list[str]] = {}
        self.risk: dict[str, str] = {}
        self.labels: dict[str, list[str]] = {}
        self.test_only: dict[str, bool] = {}
        self.libraries: dict[str, dict[str, Any]] = {}

    # -- helpers
    def _depend(self, ref: str, on: str) -> None:
        lst = self.deps.setdefault(ref, [])
        if on not in lst and on != ref:
            lst.append(on)

    def _note(self, ref: str, use_risk: str, label: str, test: bool) -> None:
        old = self.risk.get(ref, "none")
        self.risk[ref] = max(old, use_risk, key=_RISK_ORDER.index)
        lbls = self.labels.setdefault(ref, [])
        if label not in lbls:
            lbls.append(label)
        self.test_only[ref] = self.test_only.get(ref, True) and test

    def _occurrence(self, ref: str, occ: dict[str, Any]) -> None:
        occs = self.components[ref].setdefault("evidence", {}).setdefault("occurrences", [])
        if occ not in occs:
            occs.append(occ)

    def algorithm(self, algo: Algo) -> str:
        ref = f"crypto/algorithm/{_slug(algo.name)}"
        if ref not in self.components:
            comp: dict[str, Any] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": algo.name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": algo.properties(),
                },
            }
            if algo.oid:
                comp["cryptoProperties"]["oid"] = algo.oid
            self.components[ref] = comp
        return ref

    def protocol(self, ptype: str, name: str, version: str | None, key: str) -> str:
        ref = f"crypto/protocol/{_slug(key)}"
        if ref not in self.components:
            props: dict[str, Any] = {"type": ptype}
            if version:
                props["version"] = version
            self.components[ref] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": name,
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": props},
            }
        return ref

    def add_use(self, use: CryptoUse, occ: dict[str, Any], test: bool) -> str | None:
        algo = classify(use)
        if algo is None:
            return None
        ref = self.algorithm(algo)
        self._occurrence(ref, occ)
        self._note(ref, use.quantum_risk.value, use.algorithm, test)
        return ref

    # -- code
    def add_code(self, result: ScanResult) -> list[dict[str, Any]]:
        repos = [a for a in result.assets if a.type == AssetType.REPOSITORY]
        multi = len(repos) > 1
        apps = []
        for repo in repos:
            ref = f"repo/{_slug(repo.name)}"
            app: dict[str, Any] = {"type": "application", "bom-ref": ref, "name": repo.name}
            if repo.properties.get("commit"):
                app["version"] = repo.properties["commit"]
            if repo.properties.get("git_url"):
                app["externalReferences"] = [{"type": "vcs", "url": repo.properties["source"]}]
            apps.append(app)
            self.deps.setdefault(ref, [])
        for f in result.assets:
            if f.type != AssetType.SOURCE_FILE:
                continue
            test = f.properties.get("code_kind") == "test"
            if test and not self.include_tests:
                continue
            repo_ref = f"repo/{_slug(f.properties['repo'])}"
            path = f.properties["path"]
            location = f"{f.properties['repo']}/{path}" if multi else path
            for use in f.crypto_uses:
                occ: dict[str, Any] = {"location": location}
                line = use.parameters.get("line")
                if line:
                    occ["line"] = int(line)
                det = str(use.parameters.get("detector", ""))
                if det:
                    occ["symbol"] = det.split(":", 1)[-1]
                    occ["additionalContext"] = f"shorcheck detector {det}" + (
                        " (test code)" if test else ""
                    )
                if use.purpose == Purpose.LIBRARY:
                    ref = self._library(use, det)
                elif use.purpose == Purpose.PROTOCOL:
                    ref = self._code_protocol(use, occ, test)
                elif _CONFIG.search(use.algorithm):
                    ref = self._config(use, occ, test)
                elif use.purpose == Purpose.KEY_MATERIAL:
                    ref = self._private_key(use, occ, test)
                else:
                    ref = self.add_use(use, occ, test)
                if ref:
                    self._depend(repo_ref, ref)
        return apps

    def _library(self, use: CryptoUse, detector: str) -> str | None:
        """A crypto dependency as a CycloneDX library component with a package URL."""
        eco = detector.split(":", 1)[-1]
        label = use.algorithm.rsplit(" (", 1)[0]
        if label.startswith("Go 1.") or eco not in _PURL:
            return None  # the Go toolchain line is not a package
        name, _, version = label.partition(" ")
        if eco == "maven":
            purl_name = name.replace(":", "/")
        elif eco == "npm" and name.startswith("@"):
            purl_name = "%40" + name[1:]
        else:
            purl_name = name
        purl = f"pkg:{_PURL[eco]}/{purl_name}" + (f"@{version}" if version else "")
        ref = f"lib/{purl}"
        if ref not in self.libraries:
            comp: dict[str, Any] = {"type": "library", "bom-ref": ref, "name": name, "purl": purl}
            if version:
                comp["version"] = version
            comp["properties"] = [
                {"name": "shorcheck:quantum-risk", "value": use.quantum_risk.value}
            ]
            self.libraries[ref] = comp
        return ref

    def _code_protocol(self, use: CryptoUse, occ: dict[str, Any], test: bool) -> str | None:
        label = use.algorithm
        if _NOT_AN_ASSET.search(label):
            return None
        versions = _tls_versions(label)
        if versions:
            ref = None
            for v in versions:
                ptype = "tls"
                name = f"SSL {v[4:]}" if v.startswith("SSL") else f"TLS {v}"
                ref = self.protocol(ptype, name, v.removeprefix("SSL "), f"tls-{v}")
                self._occurrence(ref, occ)
                self._note(ref, use.quantum_risk.value, label, test)
            return ref
        # A named TLS policy (cloud load balancer, ssl policy profile, ...).
        ref = self.protocol("tls", label, None, f"tls-policy-{label}")
        self._occurrence(ref, occ)
        self._note(ref, use.quantum_risk.value, label, test)
        return ref

    def _config(self, use: CryptoUse, occ: dict[str, Any], test: bool) -> str:
        """A TLS/SSH setting (group list, policy, cipher list) as a protocol component."""
        label = use.algorithm
        ptype = "ssh" if label.lower().startswith("ssh") else "tls"
        ref = self.protocol(ptype, label, None, f"{ptype}-config-{label}")
        self._occurrence(ref, occ)
        self._note(ref, use.quantum_risk.value, label, test)
        return ref

    def _private_key(self, use: CryptoUse, occ: dict[str, Any], test: bool) -> str:
        algo = classify(use)
        kind = use.algorithm.replace(" private key", "")
        ref = f"crypto/private-key/{_slug(kind)}"
        if ref not in self.components:
            rcm: dict[str, Any] = {"type": "private-key", "format": "PEM"}
            if algo:
                rcm["algorithmRef"] = self.algorithm(algo)
                self._depend(ref, rcm["algorithmRef"])
            self.components[ref] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": f"{kind} private key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": rcm,
                },
            }
        self._occurrence(ref, occ)
        self._note(ref, use.quantum_risk.value, use.algorithm, test)
        return ref

    # -- endpoints
    def add_endpoints(self, result: ScanResult) -> None:
        by_id = {a.id: a for a in result.assets}
        for a in result.assets:
            if a.type == AssetType.ENDPOINT:
                self._endpoint(a, by_id)
            elif a.type == AssetType.DNS_ZONE and a.crypto_uses:
                self._dnssec(a)

    def _endpoint(self, a: Asset, by_id: dict[str, Asset]) -> None:
        proto = str(a.properties.get("protocol", "")).upper()
        scheme = "ssh" if proto == "SSH" else "tls"
        url = f"{scheme}://{a.name}"
        svc_ref = f"service/{_slug(a.id)}"
        self.services.append({"bom-ref": svc_ref, "name": a.name, "endpoints": [url]})
        occ = {"location": url, "additionalContext": "shorcheck live probe"}
        algo_refs: list[str] = []
        version = None
        suites: list[dict[str, Any]] = []
        for use in a.crypto_uses:
            if use.purpose == Purpose.PROTOCOL:
                vs = _tls_versions(use.algorithm)
                version = vs[0] if vs else version
                continue
            ref = self.add_use(use, occ, False)
            if not ref:
                continue
            algo_refs.append(ref)
            suite = use.parameters.get("cipher_suite")
            if suite:
                suites.append({"name": suite, "algorithms": [ref]})
        if scheme == "ssh":
            pref = self.protocol("ssh", f"SSH {a.name}", "2.0", f"ssh-{a.id}")
        else:
            pref = self.protocol("tls", f"TLS {a.name}", version, f"tls-{a.id}")
        props = self.components[pref]["cryptoProperties"]["protocolProperties"]
        if suites:
            # The default suite also uses the negotiated key exchange.
            kex = [
                r
                for r in algo_refs
                if self.components[r]["cryptoProperties"]["algorithmProperties"]["primitive"]
                in ("kem", "key-agree")
            ]
            for s in suites:
                if s["name"].startswith("TLS_RSA_"):
                    continue
                s["algorithms"] = list(dict.fromkeys(kex[:1] + s["algorithms"]))
            props["cipherSuites"] = suites
        if algo_refs:
            props["cryptoRefArray"] = list(dict.fromkeys(algo_refs))
        self._occurrence(pref, occ)
        self._note(pref, _worst(a.crypto_uses), proto or "TLS", False)
        self._depend(svc_ref, pref)
        for r in algo_refs:
            self._depend(pref, r)
        cert_id = a.properties.get("certificate")
        if cert_id and cert_id in by_id:
            cref = self._certificate(by_id[cert_id], occ)
            self._depend(pref, cref)

    def _certificate(self, c: Asset, occ: dict[str, Any]) -> str:
        ref = f"crypto/certificate/{_slug(c.id)}"
        key_use = next((u for u in c.crypto_uses if u.purpose == Purpose.CERTIFICATE), None)
        sig_use = next((u for u in c.crypto_uses if u.purpose == Purpose.SIGNATURE), None)
        props: dict[str, Any] = {
            "subjectName": c.name,
            "issuerName": c.properties.get("issuer", ""),
            "certificateFormat": "X.509",
        }
        if c.properties.get("not_after"):
            props["notValidAfter"] = c.properties["not_after"]
        if sig_use:
            sref = self.add_use(sig_use, occ, False)
            if sref:
                props["signatureAlgorithmRef"] = sref
                self._depend(ref, sref)
        if key_use:
            aref = self.add_use(key_use, occ, False)
            kref = f"crypto/public-key/{_slug(c.id)}"
            rcm: dict[str, Any] = {"type": "public-key"}
            if aref:
                rcm["algorithmRef"] = aref
                self._depend(kref, aref)
            if key_use.key_size:
                rcm["size"] = key_use.key_size
            self.components[kref] = {
                "type": "cryptographic-asset",
                "bom-ref": kref,
                "name": f"{key_use.algorithm} public key of {c.name}",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": rcm,
                },
            }
            self._occurrence(kref, occ)
            self._note(kref, key_use.quantum_risk.value, key_use.algorithm, False)
            props["subjectPublicKeyRef"] = kref
            self._depend(ref, kref)
        self.components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": c.name,
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": props},
        }
        self._occurrence(ref, occ)
        self._note(ref, _worst(c.crypto_uses), "X.509 certificate", False)
        return ref

    def _dnssec(self, a: Asset) -> None:
        zone = a.name
        pref = self.protocol("other", f"DNSSEC {zone}", None, f"dnssec-{zone}")
        occ = {"location": f"dns://{zone}", "additionalContext": "shorcheck DNSSEC check"}
        refs = [r for u in a.crypto_uses if (r := self.add_use(u, occ, False))]
        if refs:
            props = self.components[pref]["cryptoProperties"]["protocolProperties"]
            props["cryptoRefArray"] = list(dict.fromkeys(refs))
        for r in refs:
            self._depend(pref, r)
        self._occurrence(pref, occ)
        self._note(pref, _worst(a.crypto_uses), "DNSSEC", False)

    # -- Google Cloud
    def add_cloud(self, result: ScanResult) -> None:
        """Google Cloud and AWS configuration scans (same asset shapes)."""
        by_id = {a.id: a for a in result.assets}
        provider = result.environment.get("scan_type", "gcp")
        for a in result.assets:
            if a.properties.get("location_uri"):
                where = f"{a.properties['location_uri']}/" + a.id.split(":", 3)[-1]
            else:
                where = f"gcp://{a.properties.get('project', '')}/" + a.id.split(":", 3)[-1]
            loc = {
                "location": where,
                "additionalContext": f"shorcheck {provider.upper()} collector",
            }
            if a.type == AssetType.CERTIFICATE:
                self._certificate(a, loc)
            elif a.type == AssetType.KEY:
                self._cloud_key(a, loc)
            elif a.type == AssetType.TLS_POLICY:
                ref = self.protocol("tls", f"TLS policy {a.name}", None, f"gcp-{a.id}")
                props = self.components[ref]["cryptoProperties"]["protocolProperties"]
                feats = a.properties.get("enabled_features") or []
                if feats:
                    props["cipherSuites"] = [{"name": f} for f in feats]
                refs = []
                for use in a.crypto_uses:
                    if use.purpose == Purpose.PROTOCOL:
                        props["version"] = use.algorithm.replace("TLS ", "") + "+"
                        continue
                    r = self.add_use(use, loc, False)
                    if r:
                        refs.append(r)
                if refs:
                    props["cryptoRefArray"] = refs
                    for r in refs:
                        self._depend(ref, r)
                self._occurrence(ref, loc)
                self._note(ref, _worst(a.crypto_uses), f"{provider.upper()} TLS policy", False)
            elif a.type == AssetType.LB_FRONTEND:
                svc = f"service/{_slug(a.id)}"
                ep = a.properties.get("endpoint_uri") or (
                    f"tls://{a.properties.get('ip')}:{a.properties.get('port')}"
                )
                self.services.append({"bom-ref": svc, "name": a.name, "endpoints": [ep]})
                pol = by_id.get(a.properties.get("ssl_policy", ""))
                if pol:
                    self._depend(svc, f"crypto/protocol/{_slug('gcp-' + pol.id)}")
                for cid in a.properties.get("certificates", []):
                    self._depend(svc, f"crypto/certificate/{_slug(cid)}")
            elif a.type == AssetType.DATABASE:
                svc = f"service/{_slug(a.id)}"
                self.services.append({"bom-ref": svc, "name": a.name})
                ca = a.properties.get("server_ca")
                if ca:
                    self._depend(svc, f"crypto/certificate/{_slug(ca)}")
                for use in a.crypto_uses:  # e.g. the RDS server CA, known by name only
                    r = self.add_use(use, loc, False)
                    if r:
                        self._depend(svc, r)
        # Frontends can be listed before their policy: drop links to refs never created.
        known = set(self.components) | {s["bom-ref"] for s in self.services}
        for ref, on in self.deps.items():
            self.deps[ref] = [r for r in on if r in known]

    def _cloud_key(self, a: Asset, occ: dict[str, Any]) -> None:
        use = a.crypto_uses[0]
        aref = self.add_use(use, occ, False)
        algo = self.components[aref] if aref else None
        prim = algo["cryptoProperties"]["algorithmProperties"]["primitive"] if algo else ""
        kind = "secret-key" if prim in ("ae", "block-cipher", "mac") else "private-key"
        ref = f"crypto/key/{_slug(a.id)}"
        rcm: dict[str, Any] = {"type": kind, "id": a.id.split(":", 3)[-1]}
        if aref:
            rcm["algorithmRef"] = aref
            self._depend(ref, aref)
        if use.key_size:
            rcm["size"] = use.key_size
        state = a.properties.get("primary_state")
        if a.properties.get("live_versions") == 0:
            rcm["state"] = "destroyed"
        elif state == "ENABLED" or (
            a.properties.get("kind") == "service-account-key" and not a.properties.get("disabled")
        ):
            rcm["state"] = "active"
        elif state == "DISABLED" or a.properties.get("disabled"):
            rcm["state"] = "suspended"
        self.components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": a.name,
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": rcm,
            },
        }
        self._occurrence(ref, occ)
        self._note(ref, use.quantum_risk.value, use.algorithm, False)

    # -- output
    def finish(self) -> list[dict[str, Any]]:
        out = []
        for ref, comp in self.components.items():
            props = [{"name": "shorcheck:quantum-risk", "value": self.risk.get(ref, "none")}]
            for lbl in self.labels.get(ref, []):
                if lbl != comp["name"]:
                    props.append({"name": "shorcheck:detected-as", "value": lbl})
            if self.test_only.get(ref):
                props.append({"name": "shorcheck:test-code-only", "value": "true"})
            comp["properties"] = props
            out.append(comp)
        order = {"algorithm": 0, "related-crypto-material": 1, "certificate": 2, "protocol": 3}
        out.sort(key=lambda c: (order[c["cryptoProperties"]["assetType"]], c["name"].lower()))
        return out


_PURL = {"pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven", "cargo": "cargo"}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._@+-]+", "-", text).strip("-").lower() or "x"


def _worst(uses: list[CryptoUse]) -> str:
    if not uses:
        return QuantumRisk.NONE.value
    return max((u.quantum_risk.value for u in uses), key=_RISK_ORDER.index)


def build_cbom(result: ScanResult, *, include_tests: bool | None = None) -> dict[str, Any]:
    """Build a CycloneDX 1.6 BOM (as a dict) from a code or endpoint scan."""
    is_code = result.environment.get("scan_type") == "code"
    if include_tests is None:
        include_tests = bool(result.environment.get("include_tests"))
    bom = _Bom(include_tests)
    apps: list[dict[str, Any]] = []
    scan_type = result.environment.get("scan_type") or "endpoints"
    if scan_type == "project":
        from .project import split

        for part in split(result):
            kind = part.environment.get("scan_type")
            if kind == "code":
                apps = bom.add_code(part)
            elif kind in ("gcp", "aws"):
                bom.add_cloud(part)
                bom.add_endpoints(part)  # AWS service endpoints tested live
            else:
                bom.add_endpoints(part)
    elif is_code:
        apps = bom.add_code(result)
    elif scan_type in ("gcp", "aws"):
        bom.add_cloud(result)
        bom.add_endpoints(result)  # AWS service endpoints tested live
    else:
        bom.add_endpoints(result)

    metadata: dict[str, Any] = {
        "timestamp": result.finished_at,
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "shorcheck",
                    "version": __version__,
                    "externalReferences": [
                        {"type": "website", "url": "https://github.com/Rounak183/shorcheck"}
                    ],
                }
            ]
        },
        "properties": [
            {"name": "shorcheck:scan-type", "value": scan_type},
            {"name": "shorcheck:include-tests", "value": str(include_tests).lower()},
            *({"name": "shorcheck:target", "value": t} for t in result.targets),
        ],
    }
    components = bom.finish() + list(bom.libraries.values())
    if len(apps) == 1:
        metadata["component"] = apps[0]
    else:
        components = apps + components

    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
    }
    if bom.services:
        doc["services"] = bom.services
    doc["dependencies"] = [{"ref": r, "dependsOn": on} for r, on in bom.deps.items()]
    return doc


def render_cbom(result: ScanResult, *, include_tests: bool | None = None) -> str:
    """Render a scan result as CycloneDX 1.6 CBOM JSON."""
    return json.dumps(build_cbom(result, include_tests=include_tests), indent=2) + "\n"
