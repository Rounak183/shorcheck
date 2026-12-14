import struct

import pytest

from shor_portero.probes.ssh import SSHParseError, parse_kexinit_payload, parse_packet


def name_list(names):
    raw = ",".join(names).encode()
    return struct.pack("!I", len(raw)) + raw


def kexinit(kex, host_keys):
    payload = bytes([20]) + b"\x00" * 16 + name_list(kex) + name_list(host_keys)
    for _ in range(6):
        payload += name_list(["aes256-gcm@openssh.com"])
    payload += name_list([]) + name_list([]) + b"\x00" + b"\x00\x00\x00\x00"
    return payload


def packet(payload: bytes) -> bytes:
    pad = 8 - ((5 + len(payload)) % 8) + 8
    return struct.pack("!IB", 1 + len(payload) + pad, pad) + payload + b"\x00" * pad


def test_parse_synthetic_kexinit():
    payload = kexinit(["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"], ["ssh-ed25519"])
    parsed, used = parse_packet(packet(payload) + b"extra")
    assert parsed == payload
    k = parse_kexinit_payload(parsed)
    assert k.kex == ["mlkem768x25519-sha256", "curve25519-sha256"]  # pseudo-algorithm dropped
    assert k.host_keys == ["ssh-ed25519"]
    assert k.fields["languages_client_to_server"] == []


def test_parse_errors():
    with pytest.raises(SSHParseError):
        parse_kexinit_payload(b"\x15" + b"\x00" * 20)
    with pytest.raises(SSHParseError):
        parse_kexinit_payload(kexinit(["a"], ["b"])[:30])
    with pytest.raises(SSHParseError):
        parse_packet(b"\x00\x00\x00\x10\x04")


def test_recorded_github_kexinit(fixture_bytes):
    k = parse_kexinit_payload(fixture_bytes("github_ssh_kexinit"))
    assert "mlkem768x25519-sha256" in k.kex
    assert "ssh-ed25519" in k.host_keys
