import hashlib


def password_digest(pw: bytes) -> str:
    return hashlib.md5(pw).hexdigest()  # security use: medium


def cache_key(url: str) -> str:
    return hashlib.sha1(url.encode()).hexdigest()  # likely non-security: low


def etag(body: bytes) -> str:
    return hashlib.md5(body, usedforsecurity=False).hexdigest()  # explicit non-security


def fine(data: bytes) -> str:
    return hashlib.new("sha256", data).hexdigest()  # not reported
