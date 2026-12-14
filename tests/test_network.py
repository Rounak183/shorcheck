"""Live checks against public hosts. Run with: pytest --run-network"""

import os
import shutil
import subprocess

import pytest

from shor_portero.probes.ssh import probe_ssh
from shor_portero.probes.tls import check_pq_hybrid

pytestmark = pytest.mark.network

OPENSSL = os.environ.get("PORTERO_OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")


def openssl_pq(host: str) -> bool | None:
    """True/False from `openssl s_client -groups X25519MLKEM768`, None if unavailable."""
    if not shutil.which(OPENSSL):
        return None
    out = subprocess.run(
        [
            OPENSSL,
            "s_client",
            "-connect",
            f"{host}:443",
            "-servername",
            host,
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
        ],
        input=b"",
        capture_output=True,
        timeout=20,
    )
    text = (out.stdout + out.stderr).decode(errors="replace")
    if "Negotiated TLS1.3 group: X25519MLKEM768" in text:
        return True
    if "handshake failure" in text or "group: <NULL>" in text:
        return False
    return None


@pytest.mark.parametrize("host,expected", [("cloudflare.com", True), ("google.com", True)])
def test_pq_supported_and_matches_openssl(host, expected):
    ev = check_pq_hybrid(host, 443)
    assert ev.result["status"] == ("supported" if expected else "not_supported")
    ref = openssl_pq(host)
    if ref is None:
        pytest.skip("OpenSSL >= 3.5 not found; set PORTERO_OPENSSL")
    assert (ev.result["status"] == "supported") == ref


def test_ssh_github():
    ev = probe_ssh("github.com", 22)
    assert ev.ok and ev.result["kex_algorithms"]
