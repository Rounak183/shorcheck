"""A thin, read-only wrapper around boto3.

Read-only by construction: :meth:`AwsClient.call` refuses any operation whose name
does not start with ``describe_``, ``list_`` or ``get_``, so the collectors cannot
create, change or delete anything even by mistake. Calls that would return secret
material are never made (no ``get_secret_value``, no KMS ``get_public_key`` is
needed either).

Credentials come from the normal AWS chain (environment, ``--profile`` / AWS
profile, SSO, instance or container role). Nothing about them is written to a
report except the account id and the caller's ARN type.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterator
from typing import Any

from .. import __version__

READ_ONLY_OPS = re.compile(r"^(describe|list|get)_[a-z0-9_]+$")
# Operations that start with get_ but are not needed or could return secrets.
FORBIDDEN_OPS = {"get_secret_value", "get_parameter", "get_parameters", "get_password_data"}

_DENIED = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedAccess",
    "AuthorizationError",
    "Forbidden",
}
_REGION_OFF = {
    "OptInRequired",
    "InvalidClientTokenId",
    "AuthFailure",
    "UnrecognizedClientException",
}


class ApiError(Exception):
    """An AWS API call failed. ``kind`` is a short machine-readable reason."""

    def __init__(self, code: str, kind: str, message: str, operation: str = "") -> None:
        super().__init__(f"{code} {kind}: {message}")
        self.code = code
        self.kind = kind
        self.message = message
        self.operation = operation


class CredentialsError(Exception):
    pass


def classify(code: str, message: str = "") -> str:
    if "service control polic" in message.lower():
        # An organization SCP denies it, typically for whole regions that are off limits.
        return "blocked-by-scp"
    if code in _DENIED or code.endswith("AccessDenied"):
        return "permission-denied"
    if code in _REGION_OFF:
        return "region-disabled"
    if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
        return "throttled"
    if code.endswith("NotFound") or code.endswith("NotFoundException"):
        return "not-found"
    return "error"


def known_profiles() -> list[str] | None:
    """The AWS profile names configured on this machine; None if boto3 is missing."""
    try:
        import boto3
    except ImportError:  # pragma: no cover - depends on the install
        return None
    try:
        return list(boto3.Session().available_profiles)
    except Exception:
        return None


class AwsClient:
    """Read-only access to one AWS account (one boto3 session)."""

    def __init__(self, profile: str | None = None, session: Any = None) -> None:
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:  # pragma: no cover - depends on the install
            raise CredentialsError(
                "the AWS collectors need boto3: pip install 'shorcheck[aws]'"
            ) from exc
        try:
            self._session = session or boto3.Session(profile_name=profile)
        except Exception as exc:  # botocore.exceptions.ProfileNotFound and friends
            msg = str(exc)
            if type(exc).__name__ == "ProfileNotFound":
                msg = (
                    f"there is no AWS profile called '{profile}' on this machine. "
                    "'aws configure list-profiles' shows the names you can use; "
                    "'aws configure sso' creates a new one"
                )
            raise CredentialsError(msg) from exc
        self._config = Config(
            user_agent_extra=f"shorcheck/{__version__}",
            retries={"max_attempts": 8, "mode": "adaptive"},
            connect_timeout=10,
            read_timeout=30,
        )
        self.profile = profile
        self.calls = 0
        self._clients: dict[tuple[str, str], Any] = {}
        self._lock = threading.Lock()
        self.identity: dict[str, str] = {}

    # -- identity -------------------------------------------------------------

    def whoami(self) -> dict[str, str]:
        """Account id and caller ARN (sts:GetCallerIdentity needs no permission)."""
        if not self.identity:
            try:
                out = self.call("sts", "us-east-1", "get_caller_identity")
            except ApiError as exc:
                raise CredentialsError(f"cannot use these AWS credentials: {exc}") from exc
            self.identity = {"account": out["Account"], "arn": out["Arn"]}
        return self.identity

    @property
    def credential_source(self) -> str:
        try:
            creds = self._session.get_credentials()
        except Exception:
            return "unknown"
        method = getattr(creds, "method", None) or "unknown"
        return f"AWS profile {self.profile}" if self.profile else f"AWS default chain ({method})"

    def default_region(self) -> str:
        return self._session.region_name or "us-east-1"

    # -- calls ----------------------------------------------------------------

    def _client(self, service: str, region: str) -> Any:
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self._session.client(
                    service, region_name=region, config=self._config
                )
            return self._clients[key]

    def call(self, service: str, region: str, op: str, **kw: Any) -> dict[str, Any]:
        if not READ_ONLY_OPS.match(op) or op in FORBIDDEN_OPS:
            raise ValueError(f"refusing non-read-only AWS operation {service}.{op}")
        from botocore.exceptions import (
            BotoCoreError,
            ClientError,
            NoCredentialsError,
            NoRegionError,
        )

        with self._lock:
            self.calls += 1
        try:
            out = getattr(self._client(service, region), op)(**kw)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            code = str(err.get("Code", "Error"))
            msg = str(err.get("Message", ""))
            raise ApiError(code, classify(code, msg), redact(msg)[:300], op) from None
        except (NoCredentialsError, NoRegionError) as exc:
            raise CredentialsError(str(exc)) from None
        except BotoCoreError as exc:
            name = type(exc).__name__
            if "Token" in name or "SSO" in name or "Credential" in name:
                raise CredentialsError(f"{name}: {exc}") from None
            raise ApiError(name, "error", str(exc)[:300], op) from None
        out.pop("ResponseMetadata", None)
        return out

    def pages(self, service: str, region: str, op: str, key: str, **kw: Any) -> Iterator[Any]:
        """Every item under ``key`` (dotted for nested keys) across all pages."""
        if not READ_ONLY_OPS.match(op) or op in FORBIDDEN_OPS:
            raise ValueError(f"refusing non-read-only AWS operation {service}.{op}")
        client = self._client(service, region)
        if not client.can_paginate(op):
            yield from _dig(self.call(service, region, op, **kw), key)
            return
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            for page in client.get_paginator(op).paginate(**kw):
                with self._lock:
                    self.calls += 1
                yield from _dig(page, key)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            code = str(err.get("Code", "Error"))
            msg = str(err.get("Message", ""))
            raise ApiError(code, classify(code, msg), redact(msg)[:300], op) from None
        except BotoCoreError as exc:
            name = type(exc).__name__
            if "Token" in name or "SSO" in name or "Credential" in name:
                raise CredentialsError(f"{name}: {exc}") from None
            raise ApiError(name, "error", str(exc)[:300], op) from None


_CALLER = re.compile(r"arn:aws[\w-]*:(?:sts|iam)::\d{12}:[\w-]+/\S+")


def redact(message: str) -> str:
    """Drop the caller's ARN from AWS error messages: for SSO it holds the user's login."""
    return _CALLER.sub("the caller", message)


def _dig_value(data: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data


def _dig(data: Any, dotted: str) -> list[Any]:
    return _dig_value(data, dotted) or []
