"""Canonical Paymos Merchant API v1 HMAC-SHA256 request signer and route/role validator.

Implements the exact Paymos wire contract:
- ``Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}``
- ``X-Request-Timestamp: {unix_seconds}``
- Canonical 5-line string: ``{timestamp}\\n{UPPERCASE_METHOD}\\n{path}\\n{query}\\n{body_hash}``
- ``body_hash``: lowercase hex SHA-256 of exact UTF-8 body bytes, or ``""`` when
  empty (never ``sha256("")``).
- RFC 3986 encode-before-sort query canonicalization with leading ``?``.
- Strict route-vs-role and environment validation on raw AND multi-pass
  percent-decoded lowercase paths (up to 6 passes, rejecting ``;`` matrix params
  and deeper encoding):
  - ``/v1/time*`` MUST be called unsigned
  - ``/v1/balances``, ``/v1/withdrawals*``, and ``/v1/sandbox/withdrawals*``
    require Payout keys (``rk_*``)
  - ``/v1/invoices*``, ``/v1/payment-channels*``, ``/v1/payment-channel-deposits*``,
    ``/v1/refunds*``, and corresponding ``/v1/sandbox/*`` routes require Payment
    keys (``pk_*``)
  - ``/v1/sandbox/*`` requires Sandbox credentials (``*_test_*``) and matching role
  - Rejects widget keys (``wgt_*``) and key/secret environment mismatches
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Union
from urllib.parse import unquote

from .redactor import (
    REDACTED,
    KeyEnvironment,
    KeyMetadata,
    KeyRole,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    decode_escaped_variants,
    redact_secrets,
    validate_credential_pair,
)
from .validation import (
    AUTHORIZATION_HEADER,
    AUTHORIZATION_SCHEME_PREFIX,
    MAX_UNIX_TIMESTAMP,
    REQUEST_TIMESTAMP_HEADER,
    inspect_multi_pass_percent,
    rfc3986_encode,
    validate_api_path,
)

__all__ = (
    "RawBodyInput",
    "SignedRequest",
    "build_string_to_sign",
    "canonicalize_query",
    "is_unsigned_route",
    "sha256_body_hash",
    "sign_request",
    "utf16_len",
    "validate_key_for_route",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*\Z", re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ENCODED_CONTROL_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE | re.ASCII)
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\s#]")


def utf16_len(value: str) -> int:
    """Return length in UTF-16 code units (matches Paymos API string length limits)."""
    return len(value.encode("utf-16-le")) // 2


@dataclass(frozen=True)
class SignedRequest:
    """Immutable canonical Paymos HMAC-SHA256 signed request with redacted ``repr``/``str``."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]

    def __post_init__(self) -> None:
        if not isinstance(self.headers, MappingProxyType):
            object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        safe_headers = {
            k: (
                f"{AUTHORIZATION_SCHEME_PREFIX}[REDACTED]"
                if k.lower() == "authorization"
                else redact_secrets(v)
            )
            for k, v in self.headers.items()
        }
        return (
            f"SignedRequest(timestamp={self.timestamp!r}, body_hash={self.body_hash!r}, "
            f"signature='[REDACTED]', authorization='{AUTHORIZATION_SCHEME_PREFIX}[REDACTED]', "
            f"headers={safe_headers!r})"
        )

    def __str__(self) -> str:
        return repr(self)


def _to_optional_bytes(body: RawBodyInput | None) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        if contains_lone_surrogate(body):
            raise ValueError("Request body string must be valid UTF-8.")
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Request body string must be valid UTF-8.") from exc
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def sha256_body_hash(body: RawBodyInput | None = None) -> str:
    """Return lowercase hex SHA-256 of exact UTF-8 body bytes, or ``""`` when body is empty."""
    raw = _to_optional_bytes(body)
    if len(raw) == 0:
        return ""
    return hashlib.sha256(raw).hexdigest()


def _normalize_signing_timestamp(timestamp: int | str) -> str:
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a positive integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp <= 0 or timestamp > MAX_UNIX_TIMESTAMP:
            raise ValueError(f"Request timestamp must be between 1 and {MAX_UNIX_TIMESTAMP}.")
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _CANONICAL_POSITIVE_INT_RE.fullmatch(timestamp) or len(timestamp) > 12:
            raise ValueError("Request timestamp must be a canonical positive Unix integer string.")
        parsed = int(timestamp)
        if parsed <= 0 or parsed > MAX_UNIX_TIMESTAMP:
            raise ValueError(f"Request timestamp must be between 1 and {MAX_UNIX_TIMESTAMP}.")
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def _unquote_strict_or_none(value: str) -> str | None:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def _reject_credential_prefix_in_value(
    value: str,
    label: str,
    *,
    strict_percent: bool = True,
) -> None:
    if not value:
        return
    if strict_percent:
        passes, exceeded = inspect_multi_pass_percent(value)
        if exceeded:
            raise ValueError(f"{label} contains excessive nested percent-encoding.")
        variants: Sequence[str] = passes
    else:
        if redact_secrets(value) == REDACTED:
            raise ValueError(
                f"{label} contains disallowed Paymos credentials or nested escape evasion."
            )
        variants = decode_escaped_variants(value)
    for item in variants:
        if contains_control_char(item):
            raise ValueError(f"{label} must not contain control characters.")
        if contains_anchored_secret_prefix(item):
            raise ValueError(f"{label} must not contain Paymos credential prefixes.")


def _reject_active_secret_in_component(component: str | None, api_secret: str, label: str) -> None:
    if not component or not api_secret:
        return
    encoded_upper = rfc3986_encode(api_secret)
    encoded_lower = encoded_upper.lower()
    if api_secret in component or encoded_upper in component or encoded_lower in component:
        raise ValueError(f"{label} must not contain the API signing secret.")
    for item in decode_escaped_variants(component):
        if api_secret in item or encoded_upper in item or encoded_lower in item:
            raise ValueError(f"{label} must not contain an encoded API signing secret.")


def canonicalize_query(params: Mapping[str, Any] | str | None) -> str:
    """Build a canonical Paymos query string (RFC 3986 encode-before-sort, leading ``?``)."""
    if params is None or params == "":
        return ""
    if params == "?":
        raise ValueError("Query string must not be a bare '?'.")

    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError(
                "Query string must be printable ASCII without '#', whitespace, or controls."
            )
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            raise ValueError("Query string must not be a bare '?'.")
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        encoded_pairs: list[tuple[str, str]] = []
        for pair in raw_query.split("&"):
            if not pair or "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            raw_key, raw_val = pair.split("=", 1)
            if not raw_key or not raw_val:
                raise ValueError("Query parameters must have non-empty keys and values.")
            if (
                _BAD_PERCENT_ESCAPE_RE.search(raw_key)
                or _BAD_PERCENT_ESCAPE_RE.search(raw_val)
                or _ENCODED_CONTROL_RE.search(raw_key)
                or _ENCODED_CONTROL_RE.search(raw_val)
            ):
                raise ValueError("Query string contains malformed or disallowed percent-encoding.")
            dec_key = _unquote_strict_or_none(raw_key)
            dec_val = _unquote_strict_or_none(raw_val)
            if (
                dec_key is None
                or dec_val is None
                or not dec_key
                or not dec_val
                or contains_control_char(dec_key)
                or contains_control_char(dec_val)
            ):
                raise ValueError("Query parameters contain invalid UTF-8 or control characters.")
            _reject_credential_prefix_in_value(raw_key, "Query parameter key", strict_percent=False)
            _reject_credential_prefix_in_value(dec_key, "Query parameter key", strict_percent=False)
            _reject_credential_prefix_in_value(raw_val, "Query parameter value", strict_percent=False)
            _reject_credential_prefix_in_value(dec_val, "Query parameter value", strict_percent=False)
            encoded_pairs.append((rfc3986_encode(dec_key), rfc3986_encode(dec_val)))
        encoded_pairs.sort()
        return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    encoded_pairs = []
    for key, raw_value in params.items():
        if (
            not isinstance(key, str)
            or not key
            or contains_control_char(key)
            or contains_lone_surrogate(key)
        ):
            raise ValueError("Query parameter keys must be non-empty strings without controls.")
        _reject_credential_prefix_in_value(key, "Query parameter key", strict_percent=False)
        if raw_value is None:
            continue
        enc_key = rfc3986_encode(key)
        if isinstance(raw_value, Sequence) and not isinstance(raw_value, (str, bytes, bytearray)):
            if len(raw_value) == 0:
                raise ValueError(f"Query filter '{key}' cannot be empty.")
            for item in raw_value:
                if isinstance(item, bool) or not isinstance(item, (str, int)):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                item_str = str(item)
                if (
                    not item_str
                    or contains_control_char(item_str)
                    or contains_lone_surrogate(item_str)
                ):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                _reject_credential_prefix_in_value(
                    item_str, "Query parameter value", strict_percent=False
                )
                encoded_pairs.append((enc_key, rfc3986_encode(item_str)))
        else:
            if isinstance(raw_value, bool) or not isinstance(raw_value, (str, int)):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            val_str = str(raw_value)
            if not val_str or contains_control_char(val_str) or contains_lone_surrogate(val_str):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            _reject_credential_prefix_in_value(
                val_str, "Query parameter value", strict_percent=False
            )
            encoded_pairs.append((enc_key, rfc3986_encode(val_str)))

    if not encoded_pairs:
        return ""
    encoded_pairs.sort()
    return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)


def _matches_route_prefix(normalized_lower_path: str, prefix: str) -> bool:
    return normalized_lower_path == prefix or normalized_lower_path.startswith(f"{prefix}/")


def _normalize_route_candidate(path: str) -> str:
    lowered = path.lower()
    if len(lowered) > 1 and lowered.endswith("/"):
        lowered = lowered[:-1]
    return lowered


def is_unsigned_route(path: str) -> bool:
    """Return ``True`` iff ``path`` (raw or multi-pass percent-decoded lowercase) targets ``/v1/time*``."""
    clean_path = validate_api_path(path)
    passes, exceeded = inspect_multi_pass_percent(clean_path)
    if exceeded:
        raise ValueError("API request path contains excessive nested percent-encoding.")
    for candidate in passes:
        if ";" in candidate:
            raise ValueError("API request path must not contain matrix parameters (';').")
        normalized = _normalize_route_candidate(candidate)
        if _matches_route_prefix(normalized, "/v1/time"):
            return True
    return False


def _validate_single_route_pass(key_meta: KeyMetadata, candidate_path: str) -> None:
    if ";" in candidate_path:
        raise ValueError("API request path must not contain matrix parameters (';').")
    normalized = _normalize_route_candidate(candidate_path)

    if _matches_route_prefix(normalized, "/v1/time"):
        raise ValueError(
            "GET /v1/time is an unsigned anonymous endpoint and must not be signed with an API key."
        )

    if _matches_route_prefix(normalized, "/v1/sandbox"):
        if key_meta.environment != KeyEnvironment.SANDBOX:
            raise ValueError(
                "Sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret."
            )
        if _matches_route_prefix(normalized, "/v1/sandbox/withdrawals"):
            if key_meta.role != KeyRole.PAYOUT:
                raise ValueError("Sandbox withdrawal routes require a Payout key (rk_test_*).")
        elif (
            _matches_route_prefix(normalized, "/v1/sandbox/invoices")
            or _matches_route_prefix(normalized, "/v1/sandbox/payment-channels")
            or _matches_route_prefix(normalized, "/v1/sandbox/payment-channel-deposits")
            or _matches_route_prefix(normalized, "/v1/sandbox/refunds")
        ):
            if key_meta.role != KeyRole.PAYMENT:
                raise ValueError(
                    "Sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*)."
                )
        return

    if _matches_route_prefix(normalized, "/v1/balances") or _matches_route_prefix(
        normalized, "/v1/withdrawals"
    ):
        if key_meta.role != KeyRole.PAYOUT:
            raise ValueError(
                "Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*)."
            )
        return

    if (
        _matches_route_prefix(normalized, "/v1/invoices")
        or _matches_route_prefix(normalized, "/v1/payment-channels")
        or _matches_route_prefix(normalized, "/v1/payment-channel-deposits")
        or _matches_route_prefix(normalized, "/v1/refunds")
    ):
        if key_meta.role != KeyRole.PAYMENT:
            raise ValueError(
                "Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*)."
            )


def validate_key_for_route(key_meta: KeyMetadata, path: str) -> None:
    """Enforce Paymos route-vs-role and environment policy on raw + multi-pass percent-decoded lowercase paths."""
    clean_path = validate_api_path(path)
    passes, exceeded = inspect_multi_pass_percent(clean_path)
    if exceeded:
        raise ValueError("API request path contains excessive nested percent-encoding.")
    for candidate in passes:
        _validate_single_route_pass(key_meta, candidate)


def build_string_to_sign(
    timestamp: int | str,
    method: str,
    path: str,
    query: Mapping[str, Any] | str | None = "",
    body: RawBodyInput | None = None,
) -> str:
    """Build canonical 5-line Paymos string-to-sign: ``'{ts}\\n{METHOD}\\n{path}\\n{query}\\n{body_hash}'``."""
    ts_str = _normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_api_path(path)
    query_str = canonicalize_query(query)
    body_hash = sha256_body_hash(body)
    return f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"


def sign_request(
    api_key: str,
    api_secret: str,
    timestamp: int | str,
    method: str,
    path: str,
    query: Mapping[str, Any] | str | None = "",
    body: RawBodyInput | None = None,
) -> SignedRequest:
    """Compute canonical Paymos HMAC-SHA256 request signing headers for ``https://api.paymos.io``."""
    key_meta = validate_credential_pair(api_key, api_secret)
    ts_str = _normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_api_path(path)
    validate_key_for_route(key_meta, clean_path)
    query_str = canonicalize_query(query)
    _reject_active_secret_in_component(clean_path, api_secret, "Request path")
    _reject_active_secret_in_component(query_str, api_secret, "Query string")

    body_hash = sha256_body_hash(body)
    canonical = f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"
    digest = hmac.new(
        api_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"{AUTHORIZATION_SCHEME_PREFIX}{api_key}:{signature}"
    headers = MappingProxyType(
        {
            AUTHORIZATION_HEADER: authorization,
            REQUEST_TIMESTAMP_HEADER: ts_str,
        }
    )
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=canonical,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )
