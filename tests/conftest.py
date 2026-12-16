import pathlib

import pytest

FIXTURES = pathlib.Path(__file__).parent / "fixtures"

# tests/fixtures/code holds synthetic repositories for the code scanner; their
# test_*.py files are sample input, not tests to run.
collect_ignore_glob = ["fixtures/*"]


def pytest_addoption(parser):
    parser.addoption(
        "--run-network", action="store_true", help="run tests that contact public hosts"
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--run-network"):
        return
    skip = pytest.mark.skip(reason="network test; pass --run-network to run")
    for item in items:
        if "network" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def fixture_bytes():
    def load(name: str) -> bytes:
        return bytes.fromhex((FIXTURES / f"{name}.hex").read_text().strip())

    return load


# --- synthetic probe results for rule and report tests ---------------------------

from shorcheck.model import Evidence  # noqa: E402
from shorcheck.probes.tls import TLSProbeResult  # noqa: E402

TS = "2026-01-01T00:00:00Z"


def ev(method, target, status, ok=True, **result):
    return Evidence(
        method=method,
        target=target,
        timestamp=TS,
        command=f"openssl s_client -connect {target}",
        result={"status": status, **result},
        ok=ok,
        error="" if ok else "TimeoutError: timed out",
    )


def tls_probe(
    host="example.test",
    pq="supported",
    tls10="rejected",
    tls11="rejected",
    rsa="rejected",
    version="TLSv1.3",
    cipher="TLS_AES_256_GCM_SHA384",
    key=("ECDSA", 256, {"curve": "secp256r1"}),
    not_after="2030-01-01T00:00:00+00:00",
    verified=True,
):
    t = f"{host}:443"
    cert = {
        "subject": f"CN={host}",
        "issuer": "CN=Test CA",
        "not_after": not_after,
        "public_key_type": key[0],
        "public_key_size": key[1],
        "public_key_params": key[2],
        "signature_algorithm": "ecdsa-with-SHA256",
        "sha256_fingerprint": "ab" * 32,
    }
    default = ev(
        "tls-default",
        t,
        "ok",
        version=version,
        cipher=cipher,
        group=None,
        certificate=cert,
        verified=verified,
        **({} if verified else {"verify_error": "self-signed certificate"}),
    )
    p = TLSProbeResult(host=host, port=443)
    p.checks = {
        "tls-default": default,
        "tls-pq-hybrid": ev(
            "tls-pq-hybrid",
            t,
            pq,
            kind="server_hello" if pq == "supported" else "alert",
            alert=None if pq == "supported" else "handshake_failure",
        ),
        "tls-legacy-1.0": ev(
            "tls-legacy-1.0", t, tls10, cipher_suite="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
        ),
        "tls-legacy-1.1": ev(
            "tls-legacy-1.1", t, tls11, cipher_suite="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
        ),
        "tls-rsa-kex": ev("tls-rsa-kex", t, rsa, cipher_suite="TLS_RSA_WITH_AES_128_GCM_SHA256"),
    }
    return p


@pytest.fixture
def make_tls_probe():
    return tls_probe


@pytest.fixture
def make_evidence():
    return ev


@pytest.fixture(autouse=True)
def _never_open_a_browser(monkeypatch):
    monkeypatch.setenv("SHORCHECK_NO_OPEN", "1")
