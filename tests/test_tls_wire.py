"""ClientHello construction and ServerHello parsing, without a network."""

import random
import struct

import pytest

from shor_portero import tls_wire as w

# --- a tiny independent ClientHello parser, so the tests don't trust the builder ---


def parse_client_hello(record: bytes) -> dict:
    assert record[0] == w.CONTENT_HANDSHAKE
    assert struct.unpack("!H", record[1:3])[0] == 0x0301
    (rec_len,) = struct.unpack("!H", record[3:5])
    assert rec_len == len(record) - 5
    hs = record[5:]
    assert hs[0] == w.HS_CLIENT_HELLO
    assert int.from_bytes(hs[1:4], "big") == len(hs) - 4
    body = hs[4:]
    pos = 0
    version = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2 + 32
    sid_len = body[pos]
    pos += 1 + sid_len
    (cs_len,) = struct.unpack("!H", body[pos : pos + 2])
    suites = [struct.unpack("!H", body[pos + 2 + i : pos + 4 + i])[0] for i in range(0, cs_len, 2)]
    pos += 2 + cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    (ext_total,) = struct.unpack("!H", body[pos : pos + 2])
    pos += 2
    assert pos + ext_total == len(body)
    exts = {}
    while pos < len(body):
        etype, elen = struct.unpack("!HH", body[pos : pos + 4])
        exts[etype] = body[pos + 4 : pos + 4 + elen]
        pos += 4 + elen
    return {"version": version, "session_id_len": sid_len, "suites": suites, "extensions": exts}


def test_pq_client_hello_structure():
    rec = w.build_client_hello_pq("example.com", rng=random.Random(1))
    ch = parse_client_hello(rec)
    assert ch["version"] == 0x0303
    assert ch["session_id_len"] == 32
    assert ch["suites"] == w.TLS13_SUITES
    exts = ch["extensions"]

    # supported_versions: list length 2, TLS 1.3 only
    assert exts[w.EXT_SUPPORTED_VERSIONS] == b"\x02\x03\x04"
    # supported_groups: only X25519MLKEM768 (0x11EC)
    assert exts[w.EXT_SUPPORTED_GROUPS] == b"\x00\x02\x11\xec"
    # key_share: one entry for 0x11EC with a 1216-byte key exchange value
    ks = exts[w.EXT_KEY_SHARE]
    (shares_len,) = struct.unpack("!H", ks[:2])
    group, kex_len = struct.unpack("!HH", ks[2:6])
    assert shares_len == len(ks) - 2 == 4 + 1216
    assert group == 0x11EC
    assert kex_len == w.X25519MLKEM768_CLIENT_SHARE_LEN == 1216
    # SNI carries the host name
    assert exts[w.EXT_SERVER_NAME].endswith(b"example.com")


def test_pq_client_hello_mlkem_key_passes_modulus_check():
    rec = w.build_client_hello_pq("example.com", rng=random.Random(7))
    ks = parse_client_hello(rec)["extensions"][w.EXT_KEY_SHARE]
    encaps_key = ks[6 : 6 + w.MLKEM768_ENCAPS_KEY_LEN]
    t_hat = encaps_key[:1152]
    for i in range(0, len(t_hat), 3):
        b0, b1, b2 = t_hat[i : i + 3]
        a = b0 | ((b1 & 0x0F) << 8)
        b = (b1 >> 4) | (b2 << 4)
        assert a < 3329 and b < 3329


def test_pq_client_hello_is_deterministic_with_seed_and_random_without():
    assert w.build_client_hello_pq("a.test", rng=random.Random(3)) == w.build_client_hello_pq(
        "a.test", rng=random.Random(3)
    )
    assert w.build_client_hello_pq("a.test") != w.build_client_hello_pq("a.test")


def test_pq_client_hello_without_sni():
    ch = parse_client_hello(w.build_client_hello_pq(None, rng=random.Random(0)))
    assert w.EXT_SERVER_NAME not in ch["extensions"]


def test_legacy_client_hello():
    ch = parse_client_hello(w.build_client_hello_legacy("example.com", 0x0301, w.LEGACY_SUITES))
    assert ch["version"] == 0x0301
    assert ch["suites"] == w.LEGACY_SUITES + [w.SCSV_EMPTY_RENEGOTIATION_INFO]
    assert w.EXT_SUPPORTED_VERSIONS not in ch["extensions"]
    assert w.EXT_SIGNATURE_ALGORITHMS not in ch["extensions"]  # TLS 1.2+ only
    ch12 = parse_client_hello(w.build_client_hello_legacy("example.com", 0x0303, w.RSA_KEX_SUITES))
    assert ch12["version"] == 0x0303
    assert w.EXT_SIGNATURE_ALGORITHMS in ch12["extensions"]


# --- synthetic server messages --------------------------------------------------


def server_hello(
    *, random_bytes=b"\x11" * 32, cipher=0x1301, extensions=b"", version=0x0303
) -> bytes:
    body = (
        struct.pack("!H", version)
        + random_bytes
        + b"\x20"
        + b"\x22" * 32
        + struct.pack("!H", cipher)
        + b"\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    return bytes([w.HS_SERVER_HELLO]) + len(body).to_bytes(3, "big") + body


def ext(t: int, data: bytes) -> bytes:
    return struct.pack("!HH", t, len(data)) + data


def record(content_type: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", content_type, 0x0303, len(payload)) + payload


def test_parse_synthetic_pq_server_hello():
    share = b"\x00" * w.X25519MLKEM768_SERVER_SHARE_LEN
    exts = ext(w.EXT_SUPPORTED_VERSIONS, b"\x03\x04") + ext(
        w.EXT_KEY_SHARE, struct.pack("!HH", 0x11EC, len(share)) + share
    )
    data = record(w.CONTENT_HANDSHAKE, server_hello(extensions=exts))
    data += record(w.CONTENT_CHANGE_CIPHER_SPEC, b"\x01")
    resp = w.parse_server_flight(data)
    assert resp.kind == "server_hello"
    assert resp.version == 0x0304 and resp.version_name == "TLSv1.3"
    assert resp.legacy_version == 0x0303
    assert resp.key_share_group == 0x11EC and resp.group_name == "X25519MLKEM768"
    assert resp.key_share_len == 1120
    assert resp.cipher_name == "TLS_AES_128_GCM_SHA256"


def test_parse_hello_retry_request():
    exts = ext(w.EXT_SUPPORTED_VERSIONS, b"\x03\x04") + ext(w.EXT_KEY_SHARE, b"\x00\x1d")
    data = record(w.CONTENT_HANDSHAKE, server_hello(random_bytes=w.HRR_RANDOM, extensions=exts))
    resp = w.parse_server_flight(data)
    assert resp.kind == "hello_retry_request"
    assert resp.group_name == "x25519"
    assert resp.key_share_len is None


def test_parse_alert():
    resp = w.parse_server_flight(record(w.CONTENT_ALERT, b"\x02\x28"))
    assert resp.kind == "alert"
    assert resp.alert_name == "handshake_failure"


def test_parse_fragmented_server_hello():
    exts = ext(w.EXT_SUPPORTED_VERSIONS, b"\x03\x04") + ext(
        w.EXT_KEY_SHARE, struct.pack("!HH", 0x001D, 32) + b"\x05" * 32
    )
    msg = server_hello(extensions=exts)
    data = record(w.CONTENT_HANDSHAKE, msg[:20]) + record(w.CONTENT_HANDSHAKE, msg[20:])
    resp = w.parse_server_flight(data)
    assert resp.kind == "server_hello"
    assert resp.group_name == "x25519"
    # and the reader knows to keep waiting while only the first fragment is in
    assert not w.records_complete(record(w.CONTENT_HANDSHAKE, msg[:20]))
    assert not w.records_complete(data[:3])
    assert w.records_complete(data)


def test_parse_tls12_server_hello_without_extensions():
    msg = server_hello(cipher=0x009C)[:-2]  # drop the empty extensions block entirely
    msg = bytes([2]) + (len(msg) - 4).to_bytes(3, "big") + msg[4:]
    resp = w.parse_server_flight(record(w.CONTENT_HANDSHAKE, msg))
    assert resp.version_name == "TLSv1.2"
    assert resp.cipher_name == "TLS_RSA_WITH_AES_128_GCM_SHA256"
    assert resp.extensions == []


def test_parse_empty_and_garbage():
    assert w.parse_server_flight(b"").kind == "closed"
    assert w.parse_server_flight(b"HTTP/1.1 400 Bad Request\r\n\r\n").kind == "unexpected"
    with pytest.raises(w.TLSParseError):
        w.parse_server_hello(b"\x03\x03")


# --- recorded fixtures ----------------------------------------------------------


def test_recorded_cloudflare_pq(fixture_bytes):
    resp = w.parse_server_flight(fixture_bytes("cloudflare_pq_serverhello"))
    assert resp.kind == "server_hello"
    assert resp.version_name == "TLSv1.3"
    assert resp.group_name == "X25519MLKEM768"
    assert resp.key_share_len == w.X25519MLKEM768_SERVER_SHARE_LEN


def test_recorded_github_alert(fixture_bytes):
    resp = w.parse_server_flight(fixture_bytes("github_pq_alert"))
    assert resp.kind == "alert" and resp.alert_name == "handshake_failure"


def test_recorded_google_tls10(fixture_bytes):
    resp = w.parse_server_flight(fixture_bytes("google_tls10_serverhello"))
    assert resp.version_name == "TLSv1.0"
    assert resp.cipher_suite in w.LEGACY_SUITES
