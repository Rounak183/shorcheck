"""TLS endpoint probe.

Four kinds of check, each producing one :class:`Evidence`:

* ``tls-pq-hybrid``    hand-built TLS 1.3 ClientHello offering only X25519MLKEM768
                       (independent of the local OpenSSL);
* ``tls-legacy-1.0`` / ``tls-legacy-1.1`` / ``tls-rsa-kex``
                       hand-built pre-1.3 ClientHellos: are deprecated versions or
                       non-forward-secret RSA key exchange still accepted?
* ``tls-default``      a normal handshake through Python's ``ssl`` module, to see
                       what an ordinary client gets and to read the certificate.

Statuses written to ``evidence.result["status"]``:
``supported`` / ``not_supported`` (PQ group), ``accepted`` / ``rejected``
(legacy checks), ``ok`` (default handshake), ``error`` (could not test).
"""

from __future__ import annotations

import hashlib
import socket
import ssl
import warnings
from dataclasses import dataclass, field

from .. import tls_wire as w
from ..model import Evidence, utc_now

OPENSSL_HINT = "openssl"  # shown in reproducible commands; any OpenSSL >= 3.5 works


@dataclass
class TLSProbeResult:
    host: str
    port: int
    checks: dict[str, Evidence] = field(default_factory=dict)


def exchange_hello(host: str, port: int, hello: bytes, timeout: float) -> bytes:
    """Send one ClientHello and return the bytes the server answered with.

    We stop reading as soon as we have an alert or the full ServerHello, so a
    probe usually takes one round trip.
    """
    data = b""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(hello)
        while not w.records_complete(data):
            try:
                chunk = sock.recv(16384)
            except (TimeoutError, ConnectionResetError):
                break
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
    return data


def _interpret(data: bytes) -> w.ServerResponse:
    try:
        return w.parse_server_flight(data)
    except w.TLSParseError:
        return w.ServerResponse(kind="unexpected", raw_hex=data.hex())


def _openssl_cmd(host: str, port: int, sni: str | None, extra: str) -> str:
    sni_part = f" -servername {sni}" if sni else ""
    return f"{OPENSSL_HINT} s_client -connect {host}:{port}{sni_part} {extra} </dev/null"


def _sni_for(host: str) -> str | None:
    """SNI must be a DNS name, never an IP literal (RFC 6066 section 3)."""
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return None
    except OSError:
        return host


def check_pq_hybrid(host: str, port: int, timeout: float = 5.0) -> Evidence:
    sni = _sni_for(host)
    evidence = Evidence(
        method="tls-pq-hybrid",
        target=f"{host}:{port}",
        timestamp=utc_now(),
        command=_openssl_cmd(host, port, sni, "-tls1_3 -groups X25519MLKEM768"),
        result={"offered_group": "X25519MLKEM768", "offered_group_code": "0x11ec"},
    )
    try:
        hello = w.build_client_hello_pq(sni)
        resp = _interpret(exchange_hello(host, port, hello, timeout))
    except OSError as exc:
        evidence.ok, evidence.error = False, f"{type(exc).__name__}: {exc}"
        evidence.result["status"] = "error"
        return evidence

    evidence.result.update(resp.summary())
    evidence.result["server_bytes_hex"] = resp.raw_hex[:4096]
    if (
        resp.kind == "server_hello"
        and resp.version == 0x0304
        and resp.key_share_group == w.GROUP_X25519MLKEM768
    ):
        evidence.result["status"] = "supported"
        if resp.key_share_len != w.X25519MLKEM768_SERVER_SHARE_LEN:
            evidence.result["note"] = (
                f"server key share is {resp.key_share_len} bytes, expected "
                f"{w.X25519MLKEM768_SERVER_SHARE_LEN}"
            )
    elif resp.kind == "hello_retry_request" and resp.key_share_group == w.GROUP_X25519MLKEM768:
        # Allowed by the RFC only if our key_share were missing; treat as supported.
        evidence.result["status"] = "supported"
    elif resp.kind in ("alert", "hello_retry_request", "server_hello", "closed"):
        evidence.result["status"] = "not_supported"
    else:
        evidence.ok = False
        evidence.result["status"] = "error"
        evidence.error = f"unexpected server response ({resp.kind})"
    return evidence


_LEGACY_CHECKS = {
    "tls-legacy-1.0": (0x0301, w.LEGACY_SUITES, "-tls1 -cipher 'DEFAULT:@SECLEVEL=0'"),
    "tls-legacy-1.1": (0x0302, w.LEGACY_SUITES, "-tls1_1 -cipher 'DEFAULT:@SECLEVEL=0'"),
    "tls-rsa-kex": (0x0303, w.RSA_KEX_SUITES, "-tls1_2 -cipher 'kRSA:@SECLEVEL=0'"),
}


def check_legacy(name: str, host: str, port: int, timeout: float = 5.0) -> Evidence:
    version, suites, openssl_args = _LEGACY_CHECKS[name]
    sni = _sni_for(host)
    evidence = Evidence(
        method=name,
        target=f"{host}:{port}",
        timestamp=utc_now(),
        command=_openssl_cmd(host, port, sni, openssl_args),
        result={
            "offered_max_version": w.version_name(version),
            "offered_suites": [w.cipher_name(s) for s in suites],
        },
    )
    try:
        hello = w.build_client_hello_legacy(sni, version, suites)
        resp = _interpret(exchange_hello(host, port, hello, timeout))
    except OSError as exc:
        evidence.ok, evidence.error = False, f"{type(exc).__name__}: {exc}"
        evidence.result["status"] = "error"
        return evidence
    evidence.result.update(resp.summary())
    evidence.result["server_bytes_hex"] = resp.raw_hex[:512]
    accepted = (
        resp.kind == "server_hello" and resp.version == version and resp.cipher_suite in suites
    )
    evidence.result["status"] = "accepted" if accepted else "rejected"
    return evidence


def describe_certificate(der: bytes) -> dict:
    """Public metadata of an X.509 certificate. No private material is involved."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    with warnings.catch_warnings():
        # Some real CAs (e.g. Cloud SQL server CAs) use non-positive serial numbers;
        # cryptography warns but parses them, which is all we need for metadata.
        warnings.simplefilter("ignore")
        cert = x509.load_der_x509_certificate(der)
        serial = cert.serial_number
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_size, params = "RSA", key.key_size, {}
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_size, params = "ECDSA", key.key_size, {"curve": key.curve.name}
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_type, key_size, params = "Ed25519", 256, {}
    elif isinstance(key, ed448.Ed448PublicKey):
        key_type, key_size, params = "Ed448", 456, {}
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, key_size, params = "DSA", key.key_size, {}
    else:
        key_type, key_size, params = type(key).__name__, None, {}

    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = sans.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = []
    sig_oid = cert.signature_algorithm_oid
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(serial, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "public_key_type": key_type,
        "public_key_size": key_size,
        "public_key_params": params,
        "signature_algorithm": getattr(sig_oid, "_name", None) or sig_oid.dotted_string,
        "signature_algorithm_oid": sig_oid.dotted_string,
        "san_dns_count": len(dns_names),
        "san_dns_sample": dns_names[:5],
        "sha256_fingerprint": hashlib.sha256(der).hexdigest(),
    }


def check_default(host: str, port: int, timeout: float = 5.0) -> Evidence:
    """Ordinary handshake with the local OpenSSL: what a typical client negotiates."""
    sni = _sni_for(host)
    evidence = Evidence(
        method="tls-default",
        target=f"{host}:{port}",
        timestamp=utc_now(),
        command=_openssl_cmd(host, port, sni, ""),
        result={"local_openssl": ssl.OPENSSL_VERSION},
    )

    def handshake(verify: bool) -> None:
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            # For an IP target, Python checks the certificate's IP SANs and sends no SNI.
            with ctx.wrap_socket(raw, server_hostname=sni or host) as tls:
                name, _proto, bits = tls.cipher()
                evidence.result.update(
                    {"version": tls.version(), "cipher": name, "cipher_bits": bits}
                )
                group = getattr(tls, "group", None)  # Python 3.15+ only
                if callable(group):
                    evidence.result["group"] = group()
                else:
                    evidence.result["group"] = None
                    evidence.result["group_note"] = (
                        "this Python cannot report the negotiated group; "
                        "see the tls-pq-hybrid check"
                    )
                der = tls.getpeercert(binary_form=True)
                if der:
                    evidence.result["certificate"] = describe_certificate(der)

    try:
        try:
            handshake(verify=True)
            evidence.result["verified"] = True
        except ssl.SSLCertVerificationError as exc:
            evidence.result["verified"] = False
            evidence.result["verify_error"] = exc.verify_message or str(exc)
            handshake(verify=False)
        evidence.result["status"] = "ok"
    except (OSError, ssl.SSLError) as exc:
        evidence.ok, evidence.error = False, f"{type(exc).__name__}: {exc}"
        evidence.result["status"] = "error"
    return evidence


def probe_tls(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    result = TLSProbeResult(host=host, port=port)
    result.checks["tls-default"] = check_default(host, port, timeout)
    result.checks["tls-pq-hybrid"] = check_pq_hybrid(host, port, timeout)
    for name in _LEGACY_CHECKS:
        result.checks[name] = check_legacy(name, host, port, timeout)
    return result
