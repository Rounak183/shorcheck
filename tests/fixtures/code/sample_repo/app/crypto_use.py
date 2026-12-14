"""Synthetic fixture: every line below is something the Python detector must find.

Never imported or executed; shorcheck only parses it.
"""

import hashlib
import ssl

import jwt
import oqs
import paramiko
from Crypto.Cipher import DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA as CRSA
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec, padding, rsa, x25519
from jose import jwt as jose_jwt


def make_keys():
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # SIG
    ecdh_key = ec.generate_private_key(ec.SECP256R1())  # SIG (EC key)
    shared = ecdh_key.exchange(ec.ECDH(), ecdh_key.public_key())  # KEX
    params = dh.generate_parameters(generator=2, key_size=2048)  # KEX
    xk = x25519.X25519PrivateKey.generate()  # KEX
    ct = signing.public_key().encrypt(b"k", padding.OAEP(mgf=None, algorithm=None, label=None))
    sig = signing.sign(b"m", padding.PKCS1v15(), hashes.SHA256())  # SIG
    ct2 = signing.public_key().encrypt(b"k", padding.PKCS1v15())  # KEX
    return shared, params, xk, ct, sig, ct2


def pycryptodome():
    k = CRSA.generate(2048)  # SIG
    c = PKCS1_OAEP.new(k)  # KEX
    d = DES3.new(b"0" * 24, DES3.MODE_ECB)  # CIPHER
    return c, d


def ssh_key(path):
    return paramiko.RSAKey.from_private_key_file(path)  # SIG


def tokens(payload, key, token):
    a = jwt.encode(payload, key, algorithm="RS256")  # SIG
    b = jwt.encode(payload, key, algorithm="HS256")  # inventory only
    c = jwt.decode(token, key, algorithms=["none"])  # JWT
    d = jwt.decode(token, options={"verify_signature": False})  # JWT
    e = jose_jwt.decode(token, key, algorithms=["ES256"])  # SIG
    return a, b, c, d, e


def legacy_tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # TLS
    ctx2 = ssl.create_default_context()
    ctx2.minimum_version = ssl.TLSVersion.TLSv1_1  # TLS
    ctx3 = ssl.create_default_context()
    ctx3.minimum_version = ssl.TLSVersion.TLSv1_2  # fine: not reported
    return ctx, ctx2, ctx3


def post_quantum():
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:  # PQ
        return kem.generate_keypair()


def rsa_in_a_comment():
    # rsa.generate_private_key(...) in a comment is not a call: not reported
    text = "ec.ECDH() inside a string is not reported either"
    return text
