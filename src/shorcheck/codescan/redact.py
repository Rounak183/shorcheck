"""Make a source line safe to put into a report.

A code finding needs a snippet so a reviewer can recognise the line, but source
lines can contain secrets (a password in a database URL, an API key next to the
call we flagged). Every snippet goes through :func:`redact` before it is stored:

* ``scheme://user:password@host``  ->  ``scheme://***@host``
* ``password = "hunter2"``          ->  ``password = "***"`` (and secret/token/key...)
* long base64 / hex runs (keys, tokens) -> ``<redacted:N chars>``
* JWTs (``eyJ...``)                  -> ``<redacted:jwt>``
* the result is cut to :data:`MAX_LEN` characters.

Lines with a PEM private key are never passed here: the key detector builds its
own snippet that contains only the key type.
"""

from __future__ import annotations

import re

MAX_LEN = 120

_URL_CREDS = re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s'\"@]+@")
_SECRET_ASSIGN = re.compile(
    r"""(?ix)
    (?P<name>[\w.\-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|
        private[_-]?key|access[_-]?key|credential|auth|key|salt)[\w\-]*)
    (?P<sep>['"]?\s*[:=]\s*)
    (?P<q>['"])(?P<val>[^'"]{1,})(?P=q)
    """
)
_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")
# 32+ characters of the base64 alphabet: candidate keys, hashes and tokens.
_LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{32,}={0,2}")
_HEX = re.compile(r"[0-9a-fA-F]{32,}")


def _looks_secret(token: str) -> bool:
    """Hex of 32+ digits, or a mix of upper case, lower case and digits (base64).

    Constants such as ``TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`` (no lower case) and
    long identifiers (no digits) are kept, so the snippet stays readable.
    """
    if _HEX.fullmatch(token.rstrip("=")):
        return True
    # Names like ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 are short words joined by
    # dashes; random base64 has long unbroken runs.
    longest_run = max(len(run) for run in re.split(r"[-_]", token))
    return (
        longest_run >= 20
        and any(c.islower() for c in token)
        and any(c.isupper() for c in token)
        and any(c.isdigit() for c in token)
    )


def redact(line: str, max_len: int = MAX_LEN) -> str:
    s = line.strip()
    s = _URL_CREDS.sub(lambda m: m.group("scheme") + "***@", s)
    s = _JWT.sub("<redacted:jwt>", s)
    s = _SECRET_ASSIGN.sub(
        lambda m: f"{m.group('name')}{m.group('sep')}{m.group('q')}***{m.group('q')}", s
    )
    s = _LONG_TOKEN.sub(
        lambda m: (
            f"<redacted:{len(m.group(0))} chars>" if _looks_secret(m.group(0)) else m.group(0)
        ),
        s,
    )
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s
