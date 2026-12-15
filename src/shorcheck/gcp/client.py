"""A minimal, read-only Google Cloud REST client.

Read-only by construction: the client can only send ``GET`` requests. It never
creates, changes or deletes anything, and it never asks for secret material
(service-account keys are listed without their key data).

Credentials, in this order:

1. ``google-auth`` Application Default Credentials, if the package is installed
   (``pip install shorcheck[gcp]``), with the read-only cloud-platform scope;
2. ``gcloud auth application-default print-access-token``;
3. ``gcloud auth print-access-token``.

No token is ever written to a report.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from typing import Any

from .. import __version__

READ_ONLY_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
USER_AGENT = f"shorcheck/{__version__} (read-only crypto inventory)"


class ApiError(Exception):
    """A Google API call failed. ``kind`` is a short machine-readable reason."""

    def __init__(self, status: int, kind: str, message: str) -> None:
        super().__init__(f"HTTP {status} {kind}: {message}")
        self.status = status
        self.kind = kind
        self.message = message


class CredentialsError(Exception):
    pass


def _classify(status: int, body: dict[str, Any]) -> str:
    err = body.get("error") or {}
    reasons = [
        d.get("reason", "")
        for d in err.get("details", [])
        if isinstance(d, dict) and d.get("reason")
    ]
    reasons += [e.get("reason", "") for e in err.get("errors", []) if isinstance(e, dict)]
    text = " ".join(reasons + [str(err.get("status", "")), str(err.get("message", ""))])
    if "SERVICE_DISABLED" in text or "accessNotConfigured" in text or "has not been used" in text:
        return "api-disabled"
    if "billing" in text.lower() and ("disabled" in text.lower() or "BILLING" in text):
        return "billing-disabled"
    if "quota project" in text.lower():
        return "needs-quota-project"
    if status == 403:
        return "permission-denied"
    if status == 404:
        return "not-found"
    if status == 401:
        return "unauthenticated"
    if status == 429:
        return "rate-limited"
    return "error"


def default_token() -> tuple[str, str]:
    """Return ``(access_token, source)``. Raises :class:`CredentialsError`."""
    google_auth_error = ""
    try:
        import google.auth  # type: ignore[import-not-found]
        import google.auth.transport.requests  # type: ignore[import-not-found]
    except ImportError:
        pass
    else:
        try:
            creds, _ = google.auth.default(scopes=[READ_ONLY_SCOPE])
            creds.refresh(google.auth.transport.requests.Request())
            return creds.token, "google-auth application default credentials (read-only scope)"
        except Exception as exc:  # fall back to gcloud, but remember why
            google_auth_error = f" (google-auth: {type(exc).__name__}: {exc})"
    gcloud = shutil.which("gcloud")
    if not gcloud:
        raise CredentialsError(
            "no Google credentials: install shorcheck[gcp] and run "
            "'gcloud auth application-default login', or install the gcloud CLI" + google_auth_error
        )
    for args, source in (
        (["auth", "application-default", "print-access-token"], "gcloud application-default"),
        (["auth", "print-access-token"], "gcloud user account"),
    ):
        try:
            out = subprocess.run(
                [gcloud, *args], capture_output=True, text=True, timeout=60, check=True
            )
        except (OSError, subprocess.SubprocessError):
            continue
        token = out.stdout.strip()
        if token:
            return token, source
    raise CredentialsError(
        "could not get a Google access token from gcloud; run "
        "'gcloud auth application-default login'" + google_auth_error
    )


class GcpClient:
    """GET-only JSON client for ``*.googleapis.com``."""

    def __init__(
        self,
        token: str | Callable[[], str] | None = None,
        *,
        timeout: float = 30.0,
    ) -> None:
        self._token = token
        self.token_source = "given"
        self.timeout = timeout
        self.calls = 0
        self._lock = threading.Lock()

    def _bearer(self) -> str:
        with self._lock:
            if self._token is None:
                self._token, self.token_source = default_token()
        return self._token() if callable(self._token) else self._token

    def get(self, url: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not url.startswith("https://") or ".googleapis.com/" not in url:
            raise ValueError(f"refusing to call a non-Google URL: {url}")
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        req = urllib.request.Request(  # noqa: S310 - https googleapis.com only, checked above
            url,
            method="GET",
            headers={
                "Authorization": f"Bearer {self._bearer()}",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        with self._lock:
            self.calls += 1
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                body = json.loads(exc.read() or b"{}")
            except ValueError:
                body = {}
            msg = (body.get("error") or {}).get("message") or exc.reason
            raise ApiError(exc.code, _classify(exc.code, body), str(msg)[:300]) from None
        except urllib.error.URLError as exc:
            raise ApiError(0, "network", str(exc.reason)[:300]) from None

    def list_all(
        self, url: str, key: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        """Follow ``nextPageToken`` and return every item under ``key``."""
        out: list[dict[str, Any]] = []
        params = dict(params or {})
        for _ in range(1000):  # hard stop, in case an API loops
            page = self.get(url, params)
            out += page.get(key, [])
            token = page.get("nextPageToken")
            if not token:
                break
            params["pageToken"] = token
        return out

    def aggregated(self, url: str, key: str) -> Iterator[tuple[str, dict[str, Any]]]:
        """Compute ``aggregatedList``: yield ``(scope, item)`` over every region."""
        params: dict[str, Any] = {"returnPartialSuccess": "true"}
        for _ in range(1000):
            page = self.get(url, params)
            for scope, block in (page.get("items") or {}).items():
                for item in block.get(key, []):
                    yield scope, item
            token = page.get("nextPageToken")
            if not token:
                break
            params["pageToken"] = token
