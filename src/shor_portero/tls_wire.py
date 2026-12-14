"""Just enough of the TLS wire format to build a ClientHello and read the reply.

Why hand-build bytes instead of using the ``ssl`` module? Whether a server accepts
``X25519MLKEM768`` must not depend on the OpenSSL version that happens to be linked
into the local Python (many still ship OpenSSL 3.0, which knows nothing about
ML-KEM). We never complete a handshake: we send one ClientHello, read the first
handshake message the server returns, and hang up. No keys are ever derived.

Layout reminders (all integers are big-endian):

    TLS record      = content_type(1) | legacy_version(2) | length(2) | fragment
    Handshake msg   = msg_type(1) | length(3) | body
    Extension       = ext_type(2) | ext_length(2) | ext_data
    Vectors carry a length prefix of 1, 2 or 3 bytes; the RFCs write
    them as <0..2^8-1>, <0..2^16-1>, <0..2^24-1>.

References: RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2),
draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768), FIPS 203 (ML-KEM).
"""

from __future__ import annotations

import os
import random
import struct
from dataclasses import dataclass, field

# --- constants ---------------------------------------------------------------

CONTENT_CHANGE_CIPHER_SPEC = 20
CONTENT_ALERT = 21
CONTENT_HANDSHAKE = 22

HS_CLIENT_HELLO = 1
HS_SERVER_HELLO = 2

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_EXTENDED_MASTER_SECRET = 0x0017
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
EXT_KEY_SHARE = 0x0033
EXT_RENEGOTIATION_INFO = 0xFF01

VERSION_NAMES = {
    0x0300: "SSLv3",
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}

# Named groups (IANA "TLS Supported Groups" registry).
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_X25519 = 0x001D
GROUP_X25519MLKEM768 = 0x11EC
GROUP_NAMES = {
    GROUP_SECP256R1: "secp256r1",
    GROUP_SECP384R1: "secp384r1",
    0x0019: "secp521r1",
    GROUP_X25519: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    GROUP_X25519MLKEM768: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
POST_QUANTUM_GROUPS = {0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED, 0x6399}

# X25519MLKEM768 key share sizes (draft-ietf-tls-ecdhe-mlkem, section 4.1).
# Note the order: the ML-KEM part comes FIRST, then X25519, for this group only.
MLKEM768_ENCAPS_KEY_LEN = 1184  # client -> server
MLKEM768_CIPHERTEXT_LEN = 1088  # server -> client
X25519_LEN = 32
X25519MLKEM768_CLIENT_SHARE_LEN = MLKEM768_ENCAPS_KEY_LEN + X25519_LEN  # 1216
X25519MLKEM768_SERVER_SHARE_LEN = MLKEM768_CIPHERTEXT_LEN + X25519_LEN  # 1120

# Cipher suites we offer or need to name.
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
# TLS 1.2 suites with *static RSA* key exchange: the client encrypts the premaster
# secret to the server's certificate key, so whoever gets that key later (or breaks
# it with Shor) decrypts every recorded session. No forward secrecy.
RSA_KEX_SUITES = [0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A]
# A broad pre-TLS1.2 offer used to test whether TLS 1.0 / 1.1 are still accepted.
LEGACY_SUITES = [
    0xC013,
    0xC014,
    0xC009,
    0xC00A,  # ECDHE-RSA/ECDSA with AES-CBC-SHA
    0x0033,
    0x0039,  # DHE-RSA with AES-CBC-SHA
    0x002F,
    0x0035,
    0x000A,  # static RSA
]
SCSV_EMPTY_RENEGOTIATION_INFO = 0x00FF

CIPHER_NAMES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
}

# Signature schemes offered in signature_algorithms (RFC 8446 section 4.2.3).
SIGNATURE_SCHEMES = [
    0x0403,  # ecdsa_secp256r1_sha256
    0x0804,  # rsa_pss_rsae_sha256
    0x0401,  # rsa_pkcs1_sha256
    0x0503,  # ecdsa_secp384r1_sha384
    0x0805,  # rsa_pss_rsae_sha384
    0x0501,  # rsa_pkcs1_sha384
    0x0806,  # rsa_pss_rsae_sha512
    0x0601,  # rsa_pkcs1_sha512
    0x0807,  # ed25519
    0x0201,  # rsa_pkcs1_sha1 (only so very old servers answer at all)
]

# A HelloRetryRequest is a ServerHello whose random is this fixed value,
# SHA-256("HelloRetryRequest") (RFC 8446 section 4.1.3).
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

ALERT_NAMES = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    120: "no_application_protocol",
}


def group_name(code: int) -> str:
    return GROUP_NAMES.get(code, f"0x{code:04x}")


def cipher_name(code: int) -> str:
    return CIPHER_NAMES.get(code, f"0x{code:04x}")


def version_name(code: int) -> str:
    return VERSION_NAMES.get(code, f"0x{code:04x}")


# --- building ------------------------------------------------------------------


def _u8(n: int) -> bytes:
    return struct.pack("!B", n)


def _u16(n: int) -> bytes:
    return struct.pack("!H", n)


def _u24(n: int) -> bytes:
    return struct.pack("!I", n)[1:]


def _vec8(data: bytes) -> bytes:
    return _u8(len(data)) + data


def _vec16(data: bytes) -> bytes:
    return _u16(len(data)) + data


def _ext(ext_type: int, data: bytes) -> bytes:
    return _u16(ext_type) + _vec16(data)


def _u16_list(values: list[int]) -> bytes:
    return b"".join(_u16(v) for v in values)


def fake_mlkem768_encaps_key(rng: random.Random | None = None) -> bytes:
    """Return a well-formed but throw-away ML-KEM-768 encapsulation key (1184 bytes).

    An ML-KEM-768 encapsulation key is 3 polynomials x 256 coefficients, each
    coefficient a number mod q = 3329 stored in 12 bits, followed by a 32-byte seed
    (rho). FIPS 203 section 7.2 makes the server run a "modulus check": every 12-bit
    value must be < 3329. Plain random bytes fail that check almost surely (each value
    has a 3329/4096 chance), and a strict server would answer with an alert instead of
    a ServerHello. So we draw coefficients below q and pack them properly. Nobody knows
    the matching decapsulation key, which is fine: we never finish the handshake.
    """
    rnd = rng or random.SystemRandom()
    out = bytearray()
    for _ in range(3 * 256 // 2):
        a = rnd.randrange(3329)
        b = rnd.randrange(3329)
        # ByteEncode_12: two 12-bit values -> three bytes, little-endian bit order.
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    out += bytes(rnd.getrandbits(8) for _ in range(32))  # rho
    assert len(out) == MLKEM768_ENCAPS_KEY_LEN
    return bytes(out)


def _random_bytes(n: int, rng: random.Random | None) -> bytes:
    if rng is None:
        return os.urandom(n)
    return bytes(rng.getrandbits(8) for _ in range(n))


def _sni_ext(server_name: str | None) -> bytes:
    if not server_name:
        return b""
    name = server_name.encode("idna")
    # ServerNameList<1..2^16-1> of { name_type(1)=0 host_name, HostName<1..2^16-1> }
    entry = _u8(0) + _vec16(name)
    return _ext(EXT_SERVER_NAME, _vec16(entry))


def _wrap_client_hello(body: bytes, record_version: int = 0x0301) -> bytes:
    handshake = _u8(HS_CLIENT_HELLO) + _u24(len(body)) + body
    # The record-layer version is frozen at 0x0301 ("TLS 1.0") by RFC 8446 for
    # compatibility; the real version negotiation happens inside the hello.
    return _u8(CONTENT_HANDSHAKE) + _u16(record_version) + _vec16(handshake)


def build_client_hello_pq(
    server_name: str | None,
    group: int = GROUP_X25519MLKEM768,
    rng: random.Random | None = None,
) -> bytes:
    """A TLS 1.3 ClientHello that offers exactly one key-exchange group.

    With only one group in supported_groups and key_share, the server has three
    honest answers: a ServerHello whose key_share names that group (supported), a
    HelloRetryRequest naming another group (impossible here, since we offered no
    other), or a handshake_failure alert (not supported).
    """
    if group != GROUP_X25519MLKEM768:
        raise ValueError("only X25519MLKEM768 key shares are implemented")
    key_share = fake_mlkem768_encaps_key(rng) + _random_bytes(X25519_LEN, rng)

    extensions = b"".join(
        [
            _sni_ext(server_name),
            # supported_versions: only TLS 1.3. ProtocolVersion versions<2..254>
            _ext(EXT_SUPPORTED_VERSIONS, _vec8(_u16(0x0304))),
            # supported_groups: NamedGroup named_group_list<2..2^16-1>
            _ext(EXT_SUPPORTED_GROUPS, _vec16(_u16(group))),
            # key_share: KeyShareEntry client_shares<0..2^16-1>,
            # KeyShareEntry = group(2) | key_exchange<1..2^16-1>
            _ext(EXT_KEY_SHARE, _vec16(_u16(group) + _vec16(key_share))),
            _ext(EXT_SIGNATURE_ALGORITHMS, _vec16(_u16_list(SIGNATURE_SCHEMES))),
            # psk_key_exchange_modes: psk_dhe_ke. Some servers expect it in 1.3 hellos.
            _ext(EXT_PSK_KEY_EXCHANGE_MODES, _vec8(_u8(1))),
        ]
    )
    body = b"".join(
        [
            _u16(0x0303),  # legacy_version: TLS 1.3 hellos claim "1.2" here
            _random_bytes(32, rng),  # random
            # legacy_session_id: 32 random bytes ("middlebox compatibility mode")
            _vec8(_random_bytes(32, rng)),
            _vec16(_u16_list(TLS13_SUITES)),  # cipher_suites
            _vec8(b"\x00"),  # legacy_compression_methods: only "null"
            _vec16(extensions),
        ]
    )
    return _wrap_client_hello(body)


def build_client_hello_legacy(
    server_name: str | None,
    version: int,
    cipher_suites: list[int],
    rng: random.Random | None = None,
) -> bytes:
    """A pre-TLS-1.3 ClientHello whose highest offered version is ``version``.

    Used to ask "do you still accept TLS 1.0 / 1.1?" and "do you accept TLS 1.2
    with static RSA key exchange?". Old-style negotiation: the client puts its
    maximum version in client_version; there is no supported_versions extension.
    """
    extensions = [
        _sni_ext(server_name),
        _ext(
            EXT_SUPPORTED_GROUPS,
            _vec16(_u16_list([GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1])),
        ),
        _ext(EXT_EC_POINT_FORMATS, _vec8(b"\x00")),  # uncompressed points only
        _ext(EXT_RENEGOTIATION_INFO, _vec8(b"")),
        _ext(EXT_EXTENDED_MASTER_SECRET, b""),
    ]
    if version >= 0x0303:
        # signature_algorithms only exists from TLS 1.2 on.
        extensions.append(_ext(EXT_SIGNATURE_ALGORITHMS, _vec16(_u16_list(SIGNATURE_SCHEMES))))
    body = b"".join(
        [
            _u16(version),
            _random_bytes(32, rng),
            _vec8(b""),  # empty session id
            _vec16(_u16_list(cipher_suites + [SCSV_EMPTY_RENEGOTIATION_INFO])),
            _vec8(b"\x00"),
            _vec16(b"".join(extensions)),
        ]
    )
    return _wrap_client_hello(body)


# --- parsing -------------------------------------------------------------------


class TLSParseError(ValueError):
    pass


@dataclass
class ServerResponse:
    """What the server said to our ClientHello.

    kind is one of ``server_hello``, ``hello_retry_request``, ``alert``,
    ``closed`` (connection closed with nothing useful) or ``unexpected``.
    """

    kind: str
    version: int | None = None  # negotiated version (supported_versions wins)
    legacy_version: int | None = None
    cipher_suite: int | None = None
    key_share_group: int | None = None
    key_share_len: int | None = None
    alert_level: int | None = None
    alert_description: int | None = None
    extensions: list[int] = field(default_factory=list)
    raw_hex: str = ""

    @property
    def version_name(self) -> str | None:
        return version_name(self.version) if self.version is not None else None

    @property
    def cipher_name(self) -> str | None:
        return cipher_name(self.cipher_suite) if self.cipher_suite is not None else None

    @property
    def group_name(self) -> str | None:
        return group_name(self.key_share_group) if self.key_share_group is not None else None

    @property
    def alert_name(self) -> str | None:
        if self.alert_description is None:
            return None
        return ALERT_NAMES.get(self.alert_description, str(self.alert_description))

    def summary(self) -> dict:
        return {
            "kind": self.kind,
            "version": self.version_name,
            "cipher_suite": self.cipher_name,
            "key_share_group": self.group_name,
            "key_share_len": self.key_share_len,
            "alert": self.alert_name,
            "extensions": [f"0x{e:04x}" for e in self.extensions],
        }


class _Reader:
    """Cursor over a bytes buffer that raises TLSParseError on short reads."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise TLSParseError(
                f"need {n} bytes at offset {self.pos}, have {len(self.data) - self.pos}"
            )
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())

    def remaining(self) -> int:
        return len(self.data) - self.pos


def parse_server_hello(body: bytes) -> ServerResponse:
    """Parse a ServerHello *body* (after the 4-byte handshake header).

    ServerHello = legacy_version(2) | random(32) | legacy_session_id_echo<0..32>
                | cipher_suite(2) | legacy_compression_method(1)
                | extensions<6..2^16-1>   (may be absent in very old servers)
    """
    r = _Reader(body)
    legacy_version = r.u16()
    server_random = r.take(32)
    r.vec8()  # session id echo
    cipher_suite = r.u16()
    r.u8()  # compression method
    is_hrr = server_random == HRR_RANDOM
    resp = ServerResponse(
        kind="hello_retry_request" if is_hrr else "server_hello",
        version=legacy_version,
        legacy_version=legacy_version,
        cipher_suite=cipher_suite,
    )
    if r.remaining() == 0:
        return resp
    exts = _Reader(r.vec16())
    while exts.remaining():
        ext_type = exts.u16()
        data = _Reader(exts.vec16())
        resp.extensions.append(ext_type)
        if ext_type == EXT_SUPPORTED_VERSIONS:
            # In ServerHello this is a single selected_version, not a list.
            resp.version = data.u16()
        elif ext_type == EXT_KEY_SHARE:
            if is_hrr:
                # HelloRetryRequest: just the NamedGroup the server wants instead.
                resp.key_share_group = data.u16()
            else:
                # ServerHello: one KeyShareEntry = group(2) | key_exchange<1..2^16-1>.
                resp.key_share_group = data.u16()
                resp.key_share_len = len(data.vec16())
    return resp


def parse_server_flight(data: bytes) -> ServerResponse:
    """Interpret the first bytes the server sent back (one or more TLS records).

    Handshake messages may be split across several records, so we concatenate
    handshake record payloads until we have the whole first message.
    """
    r = _Reader(data)
    handshake = b""
    truncated = False
    try:
        while r.remaining():
            content_type = r.u8()
            if content_type not in (CONTENT_CHANGE_CIPHER_SPEC, CONTENT_ALERT, CONTENT_HANDSHAKE):
                # Not TLS at all (e.g. a plain-HTTP server answering "HTTP/1.1 400").
                return ServerResponse(kind="unexpected", raw_hex=data.hex())
            r.u16()  # record version, meaningless here
            fragment = r.vec16()
            if content_type == CONTENT_ALERT and len(fragment) >= 2 and not handshake:
                return ServerResponse(
                    kind="alert",
                    alert_level=fragment[0],
                    alert_description=fragment[1],
                    raw_hex=data.hex(),
                )
            if content_type == CONTENT_HANDSHAKE:
                handshake += fragment
                if len(handshake) >= 4:
                    msg_len = int.from_bytes(handshake[1:4], "big")
                    if len(handshake) >= 4 + msg_len:
                        break
    except TLSParseError:
        truncated = True  # a record was cut short; maybe more bytes are coming

    if len(handshake) < 4:
        if not data:
            return ServerResponse(kind="closed")
        if truncated:
            raise TLSParseError("incomplete TLS record")
        return ServerResponse(kind="unexpected", raw_hex=data.hex())
    msg_type = handshake[0]
    msg_len = int.from_bytes(handshake[1:4], "big")
    if msg_type != HS_SERVER_HELLO:
        return ServerResponse(kind="unexpected", raw_hex=data.hex())
    if len(handshake) < 4 + msg_len:
        raise TLSParseError("ServerHello truncated")
    resp = parse_server_hello(handshake[4 : 4 + msg_len])
    resp.raw_hex = data.hex()
    return resp


def records_complete(data: bytes) -> bool:
    """True once ``data`` holds an alert or a complete first handshake message.

    Lets the socket reader stop as soon as it has enough, without waiting for
    the server's whole flight or a timeout.
    """
    try:
        resp = parse_server_flight(data)
    except TLSParseError:
        return False
    return resp.kind in ("server_hello", "hello_retry_request", "alert", "unexpected")
