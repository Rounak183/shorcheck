"""SSH probe: read the server's KEXINIT and list what it offers.

An SSH-2 connection starts in clear text (RFC 4253):

1. both sides send an identification line, e.g. ``SSH-2.0-OpenSSH_9.9\\r\\n``;
2. both sides send a KEXINIT packet listing, in preference order, the algorithms
   they support. This is all we read. We never start the key exchange and never
   attempt to authenticate.

Binary packet (before any keys exist there is no encryption and no MAC):

    uint32 packet_length | byte padding_length | payload | random padding

KEXINIT payload:

    byte SSH_MSG_KEXINIT (20) | byte[16] cookie
    name-list kex_algorithms | name-list server_host_key_algorithms
    name-list encryption c->s | name-list encryption s->c
    name-list mac c->s | name-list mac s->c
    name-list compression c->s | name-list compression s->c
    name-list languages c->s | name-list languages s->c
    boolean first_kex_packet_follows | uint32 reserved

A name-list is a uint32 length followed by comma-separated ASCII names.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

from .. import __version__
from ..model import Evidence, utc_now

SSH_MSG_KEXINIT = 20
CLIENT_IDENT = f"SSH-2.0-shor_portero_{__version__}\r\n".encode()

# Hybrid post-quantum key exchanges in SSH (OpenSSH 9.0 added sntrup761, 9.9 ML-KEM).
PQ_KEX = {
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
# Key exchanges considered weak even classically (SHA-1 or 1024-bit groups).
WEAK_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
}
# Pseudo-algorithms that only signal extensions; they are not real key exchanges.
KEX_PSEUDO_PREFIXES = ("ext-info-", "kex-strict-")

NAME_LIST_FIELDS = [
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_client_to_server",
    "encryption_server_to_client",
    "mac_client_to_server",
    "mac_server_to_client",
    "compression_client_to_server",
    "compression_server_to_client",
]


class SSHParseError(ValueError):
    pass


@dataclass
class KexInit:
    fields: dict[str, list[str]]

    @property
    def kex(self) -> list[str]:
        return [a for a in self.fields["kex_algorithms"] if not a.startswith(KEX_PSEUDO_PREFIXES)]

    @property
    def host_keys(self) -> list[str]:
        return self.fields["server_host_key_algorithms"]


def parse_kexinit_payload(payload: bytes) -> KexInit:
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise SSHParseError("not a KEXINIT message")
    pos = 1 + 16  # message type + cookie
    fields: dict[str, list[str]] = {}
    for name in NAME_LIST_FIELDS + ["languages_client_to_server", "languages_server_to_client"]:
        if pos + 4 > len(payload):
            raise SSHParseError(f"truncated before {name}")
        (length,) = struct.unpack("!I", payload[pos : pos + 4])
        pos += 4
        raw = payload[pos : pos + length]
        if len(raw) != length:
            raise SSHParseError(f"truncated in {name}")
        pos += length
        fields[name] = raw.decode("ascii", "replace").split(",") if raw else []
    return KexInit(fields)


def parse_packet(data: bytes) -> tuple[bytes, int]:
    """Return (payload, bytes consumed) for one unencrypted binary packet."""
    if len(data) < 5:
        raise SSHParseError("short packet header")
    packet_length, padding_length = struct.unpack("!IB", data[:5])
    if packet_length > 256 * 1024:
        raise SSHParseError("implausible packet length")
    if len(data) < 4 + packet_length:
        raise SSHParseError("short packet")
    payload = data[5 : 4 + packet_length - padding_length]
    return payload, 4 + packet_length


def read_server_kexinit(host: str, port: int, timeout: float) -> tuple[str, bytes]:
    """Exchange identification lines and return (server ident, KEXINIT payload)."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(CLIENT_IDENT)
        buf = b""
        ident = None
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                raise SSHParseError("connection closed before KEXINIT")
            buf += chunk
            # Servers may send other text lines before the SSH- line (RFC 4253 4.2).
            while ident is None and b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.startswith(b"SSH-"):
                    ident = line.rstrip(b"\r").decode("ascii", "replace")
            if ident is not None:
                try:
                    payload, _ = parse_packet(buf)
                    return ident, payload
                except SSHParseError:
                    if len(buf) > 512 * 1024:
                        raise
            elif len(buf) > 64 * 1024:
                raise SSHParseError("no SSH identification line")


def probe_ssh(host: str, port: int = 22, timeout: float = 5.0) -> Evidence:
    evidence = Evidence(
        method="ssh-kexinit",
        target=f"{host}:{port}",
        timestamp=utc_now(),
        command=f"ssh -vv -o BatchMode=yes -p {port} {host} exit 2>&1 | grep 'peer server KEXINIT' -A3"
        f"   # or: nmap --script ssh2-enum-algos -p {port} {host}",
        result={},
    )
    try:
        ident, payload = read_server_kexinit(host, port, timeout)
        kexinit = parse_kexinit_payload(payload)
    except (OSError, SSHParseError) as exc:
        evidence.ok, evidence.error = False, f"{type(exc).__name__}: {exc}"
        evidence.result["status"] = "error"
        return evidence
    pq = [a for a in kexinit.kex if a in PQ_KEX]
    evidence.result.update(
        {
            "status": "ok",
            "server_ident": ident,
            **kexinit.fields,
            "pq_kex_offered": pq,
            "weak_kex_offered": [a for a in kexinit.kex if a in WEAK_KEX],
            "kexinit_hex": payload.hex()[:4096],
        }
    )
    return evidence
