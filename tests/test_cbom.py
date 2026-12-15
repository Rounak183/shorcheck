"""CycloneDX 1.6 CBOM output."""

from __future__ import annotations

import json
import pathlib

import pytest

from shorcheck import cli
from shorcheck.cbom import build_cbom, classify, render_cbom
from shorcheck.codescan import scan_code
from shorcheck.model import (
    Asset,
    AssetType,
    CryptoUse,
    Owner,
    OwnerKind,
    Purpose,
    QuantumRisk,
    ScanResult,
)

SAMPLE = pathlib.Path(__file__).parent / "fixtures" / "code" / "sample_repo"
FAKE_KEY_BODY = "TUlJRmFrZUtleUZvclNob3JjaGVja1Rlc3RzT25seU5vdEFSZWFsS2V5MDAwMDAw"


@pytest.fixture(scope="module")
def code_bom():
    return build_cbom(scan_code([str(SAMPLE)]))


def _refs(bom):
    refs = [c["bom-ref"] for c in bom["components"]]
    refs += [s["bom-ref"] for s in bom.get("services", [])]
    if "component" in bom["metadata"]:
        refs.append(bom["metadata"]["component"]["bom-ref"])
    return refs


def _check_integrity(bom):
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert bom["serialNumber"].startswith("urn:uuid:")
    refs = _refs(bom)
    assert len(refs) == len(set(refs)), "bom-refs must be unique"
    for dep in bom["dependencies"]:
        assert dep["ref"] in refs
        assert all(d in refs for d in dep["dependsOn"])
    for c in bom["components"]:
        if c["type"] != "cryptographic-asset":
            continue
        cp = c["cryptoProperties"]
        assert cp["assetType"] in {
            "algorithm",
            "certificate",
            "protocol",
            "related-crypto-material",
        }
        for occ in c["evidence"]["occurrences"]:
            assert occ["location"] and not occ["location"].startswith("/")
        for key in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
            ref = cp.get("certificateProperties", {}).get(key)
            assert ref is None or ref in refs
        ref = cp.get("relatedCryptoMaterialProperties", {}).get("algorithmRef")
        assert ref is None or ref in refs
        for r in cp.get("protocolProperties", {}).get("cryptoRefArray", []):
            assert r in refs


def _by_name(bom):
    return {c["name"]: c for c in bom["components"]}


def test_code_cbom_integrity(code_bom):
    _check_integrity(code_bom)
    assert code_bom["metadata"]["component"]["type"] == "application"
    assert code_bom["metadata"]["tools"]["components"][0]["name"] == "shorcheck"


def test_code_cbom_algorithms(code_bom):
    comps = _by_name(code_bom)
    kem = comps["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]
    assert kem["primitive"] == "kem" and kem["nistQuantumSecurityLevel"] == 3
    md5 = comps["MD5"]
    assert md5["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"
    assert {o["location"] for o in md5["evidence"]["occurrences"]} >= {"app/hashes.py"}
    assert all("line" in o for o in md5["evidence"]["occurrences"])
    assert comps["TLS 1.0"]["cryptoProperties"]["protocolProperties"]["version"] == "1.0"
    risk = {p["name"]: p["value"] for p in comps["ECDH"]["properties"]}
    assert risk["shorcheck:quantum-risk"] == "high"


def test_private_key_is_metadata_only(code_bom):
    key = _by_name(code_bom)["RSA private key"]
    rcm = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert rcm["type"] == "private-key"
    assert "value" not in rcm
    text = json.dumps(code_bom)
    assert FAKE_KEY_BODY not in text
    assert "BEGIN" not in text
    assert "hunter2" not in text


def test_not_an_asset_labels_left_out(code_bom):
    names = " ".join(_by_name(code_bom))
    assert 'alg "none"' not in names
    assert "verification disabled" not in names
    assert "sslmode" not in names


def test_test_code_switch(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("import hashlib\nhashlib.md5(b'x').digest()\n")
    result = scan_code([str(tmp_path)])
    assert "MD5" not in _by_name(build_cbom(result))
    with_tests = build_cbom(result, include_tests=True)
    md5 = _by_name(with_tests)["MD5"]
    assert {"name": "shorcheck:test-code-only", "value": "true"} in md5["properties"]


def _endpoint_result() -> ScanResult:
    owner = Owner(OwnerKind.UNKNOWN, "x")
    tls = Asset(
        "tls:example.com:443",
        AssetType.ENDPOINT,
        "example.com:443",
        owner,
        crypto_uses=[
            CryptoUse(
                "X25519MLKEM768", Purpose.KEY_EXCHANGE, "TLSv1.3", quantum_risk=QuantumRisk.NONE
            ),
            CryptoUse(
                "RSA key transport",
                Purpose.KEY_EXCHANGE,
                "TLSv1.2",
                parameters={"cipher_suite": "TLS_RSA_WITH_AES_128_GCM_SHA256"},
                quantum_risk=QuantumRisk.HIGH,
            ),
            CryptoUse("TLSv1.3", Purpose.PROTOCOL, "TLS"),
            CryptoUse(
                "AES-256-GCM",
                Purpose.SYMMETRIC,
                "TLSv1.3",
                key_size=256,
                parameters={"cipher_suite": "TLS_AES_256_GCM_SHA384"},
            ),
        ],
        properties={"protocol": "TLS", "certificate": "cert:abc"},
    )
    cert = Asset(
        "cert:abc",
        AssetType.CERTIFICATE,
        "CN=example.com",
        owner,
        crypto_uses=[
            CryptoUse(
                "ECDSA",
                Purpose.CERTIFICATE,
                "X.509",
                key_size=256,
                parameters={"curve": "secp256r1"},
                quantum_risk=QuantumRisk.MEDIUM,
            ),
            CryptoUse(
                "ecdsa-with-SHA256", Purpose.SIGNATURE, "X.509", quantum_risk=QuantumRisk.MEDIUM
            ),
        ],
        properties={"issuer": "CN=Some CA", "not_after": "2027-02-01T23:47:08+00:00"},
    )
    ssh = Asset(
        "ssh:example.com:22",
        AssetType.ENDPOINT,
        "example.com:22",
        owner,
        crypto_uses=[
            CryptoUse(
                "mlkem768x25519-sha256",
                Purpose.KEY_EXCHANGE,
                "SSH-2",
                quantum_risk=QuantumRisk.NONE,
            ),
            CryptoUse(
                "curve25519-sha256", Purpose.KEY_EXCHANGE, "SSH-2", quantum_risk=QuantumRisk.HIGH
            ),
            CryptoUse("ssh-ed25519", Purpose.SIGNATURE, "SSH-2", quantum_risk=QuantumRisk.MEDIUM),
        ],
        properties={"protocol": "SSH"},
    )
    dns = Asset(
        "dns:example.com.",
        AssetType.DNS_ZONE,
        "example.com.",
        owner,
        crypto_uses=[CryptoUse("ECDSAP256SHA256", Purpose.SIGNATURE, "DNSSEC")],
    )
    return ScanResult(
        "shorcheck",
        "0",
        "2026-12-15T10:00:00Z",
        "2026-12-15T10:00:01Z",
        ["tls://example.com:443"],
        {},
        [tls, cert, ssh, dns],
        [],
    )


def test_endpoint_cbom():
    bom = build_cbom(_endpoint_result())
    _check_integrity(bom)
    comps = _by_name(bom)
    tls = comps["TLS example.com:443"]["cryptoProperties"]["protocolProperties"]
    assert tls["type"] == "tls" and tls["version"] == "1.3"
    suites = {s["name"]: s["algorithms"] for s in tls["cipherSuites"]}
    assert "crypto/algorithm/x25519mlkem768" in suites["TLS_AES_256_GCM_SHA384"]
    assert suites["TLS_RSA_WITH_AES_128_GCM_SHA256"] == ["crypto/algorithm/rsaes-pkcs1-v1_5"]
    cert = comps["CN=example.com"]["cryptoProperties"]["certificateProperties"]
    key = next(c for c in bom["components"] if c["bom-ref"] == cert["subjectPublicKeyRef"])
    assert key["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] == 256
    assert comps["SSH example.com:22"]["cryptoProperties"]["protocolProperties"]["type"] == "ssh"
    assert "DNSSEC example.com." in comps
    assert [s["endpoints"][0] for s in bom["services"]] == [
        "tls://example.com:443",
        "ssh://example.com:22",
    ]


@pytest.mark.parametrize(
    ("label", "purpose", "name", "primitive"),
    [
        ("JWT RS256 (RSA signature)", Purpose.SIGNATURE, "RSA-SHA256", "signature"),
        ("JWT ES384 (ECDSA signature)", Purpose.SIGNATURE, "ECDSA-P-384-SHA384", "signature"),
        ("JWT HS256 (HMAC)", Purpose.SYMMETRIC, "HMAC-SHA256", "mac"),
        ("JWE RSA-OAEP-256 (RSA key transport)", Purpose.KEY_EXCHANGE, "RSA-OAEP-SHA256", "pke"),
        ("JWT ML-DSA-65", Purpose.SIGNATURE, "ML-DSA-65", "signature"),
        ("ecdh-sha2-nistp384", Purpose.KEY_EXCHANGE, "ECDH-P-384", "key-agree"),
        ("diffie-hellman-group14-sha256", Purpose.KEY_EXCHANGE, "FFDH-group14", "key-agree"),
        ("ssh-rsa", Purpose.SIGNATURE, "RSA-SHA1", "signature"),
        ("sha256WithRSAEncryption", Purpose.SIGNATURE, "RSA-SHA256", "signature"),
        ("ECDH (prime256v1)", Purpose.KEY_EXCHANGE, "ECDH-P-256", "key-agree"),
        ("DES-EDE3-CBC", Purpose.SYMMETRIC, "3DES", "block-cipher"),
        ("ChaCha20-Poly1305", Purpose.SYMMETRIC, "ChaCha20-Poly1305", "ae"),
        ("RSA", Purpose.KEY_EXCHANGE, "RSAES", "pke"),
        ("something new", Purpose.HASH, "something new", "hash"),
    ],
)
def test_classify(label, purpose, name, primitive):
    algo = classify(CryptoUse(label, purpose))
    assert algo is not None
    assert (algo.name, algo.primitive) == (name, primitive)


def test_classify_skips_non_assets():
    assert classify(CryptoUse('JWT alg "none" (unsigned)', Purpose.SIGNATURE)) is None
    assert classify(CryptoUse("unsupported_kem", Purpose.KEY_EXCHANGE)) is None
    oqs = classify(CryptoUse("liboqs KEM (algorithm not literal)", Purpose.KEY_EXCHANGE))
    assert oqs is not None and oqs.primitive == "kem"


def test_cli_cbom(tmp_path):
    out = tmp_path / "cbom.json"
    assert cli.main(["code", str(SAMPLE), "--format", "cbom", "--out", str(out)]) == 0
    bom = json.loads(out.read_text())
    assert bom["specVersion"] == "1.6" and bom["components"]
    assert render_cbom(scan_code([str(SAMPLE)])).endswith("\n")
