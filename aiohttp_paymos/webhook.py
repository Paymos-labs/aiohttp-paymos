"""Constant-time Paymos ``X-Webhook-Signature`` verification and ``aiohttp.web`` middleware/helpers.

Security guarantees:
- Strictly accepts ONLY ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``
  (``t > 0``, lowercase 64-char hex).
- Enforces RFC 9110 header name syntax, rejects duplicate ``X-Webhook-Signature``
  headers via ``request.headers.getall(...)``, and rejects aliased/legacy
  signature header names even when ``X-Webhook-Signature`` is also present.
- Verifies HMAC-SHA256 over ``{t}.{raw_utf8_body}`` in constant time across ALL
  ``(secret, v1)`` pairs with ZERO early exit.
- Supports dual-secret rotation (primary ``secret`` + optional ``previous_secret``)
  and configurable replay tolerance (``0..86400s``, explicitly allowing ``0``).
- Enforces a streaming ``1 MiB`` body cap via ``request.content.iter_chunked``
  BEFORE full buffering (plus fast-fail on ``Content-Length``).
- Emits uniform RFC 9457 ``application/problem+json; charset=utf-8`` error
  responses with ``X-Content-Type-Options: nosniff`` and ``Cache-Control: no-store``
  and ZERO secret-presence oracles.
- Strict UTF-8 decoding, depth-bounded JSON parsing (``<= 32``), duplicate-key
  rejection, envelope validation, and thread-safe bounded LRU+TTL ``event_id``
  deduplication store.
"""

from __future__ import annotations

import email.message
import hashlib
import hmac
import inspect
import json
import math
import posixpath
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, NoReturn, Protocol, Union

import aiohttp
from aiohttp import http_exceptions as aiohttp_http_exceptions
from aiohttp import web

from .problem_details import (
    ProblemDetails,
    build_problem_details,
    problem_to_aiohttp_response,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_webhook_secret,
)
from .validation import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    inspect_multi_pass_percent,
    is_webhook_event,
)

__all__ = (
    "MAX_WEBHOOK_HEADER_LENGTH",
    "MAX_WEBHOOK_JSON_DEPTH",
    "MAX_WEBHOOK_SECRETS",
    "MAX_WEBHOOK_SIGNATURES",
    "PAYMOS_WEBHOOK_EVENT_KEY",
    "PAYMOS_WEBHOOK_IS_DUPLICATE_KEY",
    "PAYMOS_WEBHOOK_RAW_BODY_KEY",
    "PAYMOS_WEBHOOK_VERIFICATION_KEY",
    "EventDeduplicator",
    "HeaderInput",
    "ParsedWebhookHeader",
    "RawBodyInput",
    "SecretInput",
    "WebhookDeduplicationStore",
    "WebhookEnvironmentMismatchError",
    "WebhookError",
    "WebhookMethodNotAllowedError",
    "WebhookPayloadError",
    "WebhookPayloadTooLargeError",
    "WebhookUnsupportedMediaTypeError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "classify_webhook_secret_environment",
    "extract_aiohttp_webhook_signature_header",
    "extract_webhook_signature_header",
    "get_paymos_webhook_event",
    "is_valid_rfc9110_header_name",
    "parse_paymos_webhook",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "paymos_webhook_middleware",
    "read_limited_request_body",
    "sign_webhook_payload",
    "strict_json_loads",
    "validate_webhook_envelope",
    "validate_webhook_secret_environment_parity",
    "verify_webhook_headers",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
    "verify_webhook_signature_with_matched_secrets",
    "webhook_error_to_problem",
    "webhook_error_to_response",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
SecretInput = Union[str, Sequence[str]]
HeaderInput = Union[Mapping[str, Any], Sequence[tuple[str, str]]]
SecretResolver = Callable[[web.Request], Union[SecretInput, None, Awaitable[Union[SecretInput, None]]]]

MAX_WEBHOOK_HEADER_LENGTH = 8192
MAX_WEBHOOK_SIGNATURES = 16
MAX_WEBHOOK_SECRETS = 8
MAX_WEBHOOK_JSON_DEPTH = 32
_WEBHOOK_STREAM_CHUNK_BYTES = 16 * 1024

_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*\Z", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_MULTI_SLASH_RE = re.compile(r"/+")
_DUMMY_TIMING_KEY = b"whsec_dummy_constant_work_padding_key"
_ALIAS_VENDOR = "paymos"
_FORBIDDEN_SIGNATURE_ALIASES: tuple[str, ...] = (
    f"x-{_ALIAS_VENDOR}-signature",
    f"x-{_ALIAS_VENDOR}-webhook",
    f"x-{_ALIAS_VENDOR}-webhook-signature",
    f"{_ALIAS_VENDOR}-signature",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
)
_FORBIDDEN_SIGNATURE_ALIAS_SET: frozenset[str] = frozenset(_FORBIDDEN_SIGNATURE_ALIASES)


class WebhookError(ValueError):
    """Base error for Paymos webhook signature, framing, and payload failures."""

    http_status: int = 400
    problem_code: str = "invalid_webhook"

    def __init__(self, message: str, *, reason: str = "invalid_webhook") -> None:
        super().__init__(redact_secrets(message))
        self.reason = reason


class WebhookVerificationError(WebhookError):
    """Raised when ``X-Webhook-Signature`` cryptographic, header, or replay verification fails."""

    http_status = 401
    problem_code = "invalid_signature"

    def __init__(self, message: str, *, reason: str = "invalid_signature") -> None:
        super().__init__(message, reason=reason)


class WebhookPayloadTooLargeError(WebhookError):
    """Raised when a webhook request exceeds ``max_body_bytes``."""

    http_status = 413
    problem_code = "payload_too_large"

    def __init__(
        self,
        message: str = "Webhook payload exceeds maximum allowed size.",
        *,
        reason: str = "payload_too_large",
    ) -> None:
        super().__init__(message, reason=reason)


class WebhookPayloadError(WebhookError):
    """Raised when a verified webhook payload fails UTF-8, JSON, or envelope validation."""

    http_status = 400
    problem_code = "invalid_payload"

    def __init__(self, message: str, *, reason: str = "invalid_payload") -> None:
        super().__init__(message, reason=reason)


class WebhookMethodNotAllowedError(WebhookError):
    """Raised when a webhook endpoint receives a non-POST HTTP request."""

    http_status = 405
    problem_code = "method_not_allowed"

    def __init__(
        self,
        message: str = "Webhook endpoint requires HTTP POST.",
        *,
        reason: str = "method_not_allowed",
    ) -> None:
        super().__init__(message, reason=reason)


class WebhookUnsupportedMediaTypeError(WebhookError):
    """Raised when a webhook request sends an unsupported Content-Encoding."""

    http_status = 415
    problem_code = "unsupported_media_type"

    def __init__(
        self,
        message: str = "Webhook payload must not use Content-Encoding.",
        *,
        reason: str = "unsupported_content_encoding",
    ) -> None:
        super().__init__(message, reason=reason)


class WebhookEnvironmentMismatchError(WebhookError):
    """Raised when ``data.is_test`` conflicts with an explicit ``whsec_live_``/``whsec_test_`` secret prefix."""

    http_status = 403
    problem_code = "environment_mismatch"

    def __init__(
        self,
        message: str = "Webhook payload environment does not match the matched signing secret.",
        *,
        reason: str = "environment_mismatch",
    ) -> None:
        super().__init__(message, reason=reason)


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    matched_secret_index: int | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


_REQUEST_KEY_CLS: Any = getattr(web, "RequestKey", None)
PAYMOS_WEBHOOK_EVENT_KEY: Any = (
    _REQUEST_KEY_CLS("paymos_webhook_event", dict)
    if _REQUEST_KEY_CLS is not None
    else "paymos_webhook_event"
)
PAYMOS_WEBHOOK_RAW_BODY_KEY: Any = (
    _REQUEST_KEY_CLS("paymos_webhook_raw_body", bytes)
    if _REQUEST_KEY_CLS is not None
    else "paymos_webhook_raw_body"
)
PAYMOS_WEBHOOK_VERIFICATION_KEY: Any = (
    _REQUEST_KEY_CLS("paymos_webhook_verification", WebhookVerificationResult)
    if _REQUEST_KEY_CLS is not None
    else "paymos_webhook_verification"
)
PAYMOS_WEBHOOK_IS_DUPLICATE_KEY: Any = (
    _REQUEST_KEY_CLS("paymos_webhook_is_duplicate", bool)
    if _REQUEST_KEY_CLS is not None
    else "paymos_webhook_is_duplicate"
)


def webhook_error_to_problem(exc: WebhookError) -> ProblemDetails:
    """Map a :class:`WebhookError` to a fixed, non-oracle RFC 9457 :class:`ProblemDetails`.

    All authentication, header, secret, and replay failures produce the exact
    same HTTP 401 ``invalid_signature`` envelope with zero secret-presence oracles
    and zero exception-message leakage.
    """
    if isinstance(exc, WebhookPayloadTooLargeError):
        return build_problem_details(
            413,
            "payload_too_large",
            "Webhook payload exceeds maximum allowed size.",
        )
    if isinstance(exc, WebhookMethodNotAllowedError):
        return build_problem_details(
            405,
            "method_not_allowed",
            "Webhook endpoint requires HTTP POST.",
        )
    if isinstance(exc, WebhookUnsupportedMediaTypeError):
        return build_problem_details(
            415,
            "unsupported_media_type",
            "Webhook payload must not use Content-Encoding.",
        )
    if isinstance(exc, WebhookPayloadError):
        return build_problem_details(
            400,
            "invalid_payload",
            "Webhook payload is malformed.",
        )
    if isinstance(exc, WebhookEnvironmentMismatchError):
        return build_problem_details(
            403,
            "environment_mismatch",
            "Webhook payload environment does not match the matched signing secret.",
        )
    return build_problem_details(
        401,
        "invalid_signature",
        "Webhook signature verification failed.",
    )


def webhook_error_to_response(exc: WebhookError) -> web.Response:
    """Convert a :class:`WebhookError` into an RFC 9457 ``aiohttp.web.Response`` with security headers."""
    problem = webhook_error_to_problem(exc)
    extra: dict[str, str] | None = {"Allow": "POST"} if problem.status == 405 else None
    resp = problem_to_aiohttp_response(problem, extra_headers=extra)
    if problem.status in (413, 415):
        # Close transport immediately so aiohttp does not drain an unbounded or compressed body.
        resp.force_close()
    return resp


def is_valid_rfc9110_header_name(name: Any) -> bool:
    """Return ``True`` iff ``name`` is a valid RFC 9110 HTTP field-name token."""
    return isinstance(name, str) and bool(name) and bool(_RFC9110_HEADER_NAME_RE.fullmatch(name))


def _iter_header_pairs(headers: HeaderInput) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, email.message.Message):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookVerificationError(
                    "HTTP header name must be a string.",
                    reason="invalid_header_name",
                )
            if not isinstance(raw_val, str):
                raise WebhookVerificationError(
                    "HTTP header value must be a string.",
                    reason="invalid_header_value",
                )
            pairs.append((raw_name, raw_val))
        return pairs

    if isinstance(headers, Mapping):
        # multidict.MultiMapping (aiohttp CIMultiDict / MultiDict / CIMultiDictProxy)
        # exposes .getall() and yields all duplicate entries directly via .items().
        if callable(getattr(headers, "getall", None)):
            for raw_name, raw_val in headers.items():
                if not isinstance(raw_name, str):
                    raise WebhookVerificationError(
                        "HTTP header name must be a string.",
                        reason="invalid_header_name",
                    )
                if not isinstance(raw_val, str):
                    raise WebhookVerificationError(
                        "HTTP header value must be a string.",
                        reason="invalid_header_value",
                    )
                pairs.append((raw_name, raw_val))
            return pairs

        get_all = getattr(headers, "get_all", None) or getattr(headers, "getlist", None)
        if callable(get_all):
            seen_exact_names: set[str] = set()
            for raw_name in headers.keys():
                if not isinstance(raw_name, str):
                    raise WebhookVerificationError(
                        "HTTP header name must be a string.",
                        reason="invalid_header_name",
                    )
                if raw_name in seen_exact_names:
                    continue
                seen_exact_names.add(raw_name)
                values = get_all(raw_name)
                if values is None:
                    continue
                for val in values:
                    if not isinstance(val, str):
                        raise WebhookVerificationError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                        )
                    pairs.append((raw_name, val))
            return pairs

        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookVerificationError(
                    "HTTP header name must be a string.",
                    reason="invalid_header_name",
                )
            if isinstance(raw_val, str):
                pairs.append((raw_name, raw_val))
            elif isinstance(raw_val, Sequence) and not isinstance(raw_val, (bytes, bytearray)):
                for item in raw_val:
                    if not isinstance(item, str):
                        raise WebhookVerificationError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                        )
                    pairs.append((raw_name, item))
            else:
                raise WebhookVerificationError(
                    "HTTP header value must be a string.",
                    reason="invalid_header_value",
                )
        return pairs

    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        for entry in headers:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], str)
            ):
                raise WebhookVerificationError(
                    "HTTP header pairs must be (name, value) string tuples.",
                    reason="invalid_header_name",
                )
            pairs.append((entry[0], entry[1]))
        return pairs

    raise WebhookVerificationError(
        "HTTP headers must be a mapping or sequence of (name, value) tuples.",
        reason="invalid_header_name",
    )


def extract_webhook_signature_header(headers: HeaderInput) -> str:
    """Strictly extract the single ``X-Webhook-Signature`` header with RFC 9110 validation.

    Rejects:
    - Any header name violating RFC 9110 token syntax
    - Control characters or lone surrogates in header values
    - Any aliased/legacy signature header
    - Missing or duplicate ``X-Webhook-Signature`` headers
    """
    pairs = _iter_header_pairs(headers)
    matched_values: list[str] = []

    for name, value in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookVerificationError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookVerificationError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
            )
        lower_name = name.lower()
        if lower_name in _FORBIDDEN_SIGNATURE_ALIAS_SET:
            raise WebhookVerificationError(
                f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
                reason="forbidden_header_alias",
            )
        if lower_name == _CANONICAL_HEADER_LOWER:
            matched_values.append(value)

    if not matched_values:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    if len(matched_values) > 1:
        raise WebhookVerificationError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
        )
    return matched_values[0]


def extract_aiohttp_webhook_signature_header(request: web.BaseRequest) -> str:
    """Extract and validate ``X-Webhook-Signature`` from an ``aiohttp.web.BaseRequest``.

    Uses ``request.headers.getall(...)`` to strictly reject duplicate
    ``X-Webhook-Signature`` headers and forbidden alias headers, and validates
    all raw/decoded header names and values against RFC 9110.
    """
    headers = request.headers

    # Explicitly reject forbidden signature aliases via request.headers.getall
    for alias in _FORBIDDEN_SIGNATURE_ALIASES:
        if headers.getall(alias, ()):
            raise WebhookVerificationError(
                f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
                reason="forbidden_header_alias",
            )

    # Explicitly reject missing or duplicate canonical signature headers via request.headers.getall
    canonical_values = headers.getall(WEBHOOK_SIGNATURE_HEADER, ())
    if not canonical_values:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    if len(canonical_values) > 1:
        raise WebhookVerificationError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
        )

    # Also validate all header names/values against RFC 9110 token syntax & controls.
    return extract_webhook_signature_header(headers)


def _to_required_bytes(body: Any) -> bytes | None:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        if contains_lone_surrogate(body):
            return None
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def _normalize_webhook_secrets(
    secret: SecretInput | None,
    previous_secret: str | None = None,
) -> list[bytes] | None:
    candidates: list[Any] = []
    if secret is None:
        return None
    if isinstance(secret, str):
        candidates.append(secret)
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        candidates.extend(secret)
    else:
        return None

    if previous_secret is not None:
        if not isinstance(previous_secret, str):
            return None
        if previous_secret != "":
            candidates.append(previous_secret)

    if not candidates or len(candidates) > MAX_WEBHOOK_SECRETS:
        return None

    encoded: list[bytes] = []
    seen: set[bytes] = set()
    for item in candidates:
        try:
            clean = validate_webhook_secret(item)
        except ValueError:
            return None
        key_bytes = clean.encode("utf-8")
        if key_bytes not in seen:
            seen.add(key_bytes)
            encoded.append(key_bytes)
    return encoded if encoded else None


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: int | None = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []

    for part in header.split(","):
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            if len(value) > 12:
                return None
            parsed_ts = int(value)
            if parsed_ts <= 0 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
            timestamp_str = value
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        else:
            return None

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
    )


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase 64-char hex HMAC-SHA256 webhook signature over ``{t}.{raw_body}``."""
    clean_secret = validate_webhook_secret(secret)
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(f"Webhook timestamp must be an integer between 1 and {MAX_UNIX_TIMESTAMP}.")
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(clean_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header with optional dual-``v1`` rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret != "":
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def classify_webhook_secret_environment(secret: str | bytes | None) -> bool | None:
    """Return ``False`` for ``whsec_live_*``, ``True`` for ``whsec_test_*``, else ``None``."""
    if isinstance(secret, bytes):
        try:
            secret_str = secret.decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(secret, str):
        secret_str = secret
    else:
        return None
    lower = secret_str.lower()
    if lower.startswith("whsec_live_"):
        return False
    if lower.startswith("whsec_test_"):
        return True
    return None


def validate_webhook_secret_environment_parity(
    event_data: Any,
    matched_secrets: str | Sequence[str] | None,
) -> None:
    """Enforce explicit ``whsec_live_``/``whsec_test_`` matched secret vs strict boolean ``data.is_test`` parity.

    Generic unprefixed ``whsec_*`` secrets remain backwards compatible.
    """
    if matched_secrets is None:
        return
    if isinstance(matched_secrets, str):
        candidates: tuple[str, ...] = (matched_secrets,)
    else:
        candidates = tuple(matched_secrets)

    explicit_expected: set[bool] = set()
    for secret_item in candidates:
        expected = classify_webhook_secret_environment(secret_item)
        if expected is not None:
            explicit_expected.add(expected)

    if len(explicit_expected) > 1:
        raise WebhookEnvironmentMismatchError()
    if not explicit_expected:
        return

    expected_is_test = next(iter(explicit_expected))
    raw_is_test = event_data.get("is_test") if isinstance(event_data, Mapping) else None
    if type(raw_is_test) is not bool or raw_is_test is not expected_is_test:
        raise WebhookEnvironmentMismatchError()


def verify_webhook_signature_with_matched_secrets(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> tuple[WebhookVerificationResult, tuple[str, ...]]:
    """Verify ``X-Webhook-Signature`` in constant time and return ``(result, matched_secrets)``."""
    if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes < 1:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_max_body_bytes",
                message="max_body_bytes must be a positive integer.",
            ),
            (),
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_body",
                message="Webhook body must be bytes or valid UTF-8 string.",
            ),
            (),
        )
    if len(raw_bytes) > max_body_bytes:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="payload_too_large",
                message=f"Webhook payload exceeds maximum allowed size of {max_body_bytes} bytes.",
            ),
            (),
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_tolerance",
                message=(
                    f"Webhook tolerance must be an integer between "
                    f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
                ),
            ),
            (),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds <= 0
            or now_seconds > MAX_UNIX_TIMESTAMP
        ):
            return (
                WebhookVerificationResult(
                    valid=False,
                    reason="invalid_timestamp",
                    message="Reference Unix timestamp must be a positive integer.",
                ),
                (),
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="missing_signature",
                message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            ),
            (),
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="malformed_header",
                message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
            ),
            (),
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="timestamp_skew",
                message="Webhook timestamp is outside the allowed replay tolerance window.",
                timestamp=parsed.timestamp,
                signature_count=len(parsed.signatures),
                skew_seconds=skew,
            ),
            (),
        )

    signed_payload = parsed.timestamp_str.encode("ascii") + b"." + raw_bytes
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    secret_bytes_list = _normalize_webhook_secrets(secret, previous_secret=previous_secret)
    if secret_bytes_list is None:
        # Execute constant-work dummy HMAC + compare_digest over {t}.{raw_bytes} ONLY
        # when skew <= tolerance_seconds to eliminate both secret-presence and stale-body
        # timing oracles.
        dummy_digest = hmac.new(_DUMMY_TIMING_KEY, signed_payload, hashlib.sha256).digest()
        for candidate_digest in candidate_digests:
            hmac.compare_digest(candidate_digest, dummy_digest)
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_secret",
                message="At least one valid whsec_* webhook signing secret is required.",
                timestamp=parsed.timestamp,
                signature_count=len(parsed.signatures),
                skew_seconds=skew,
            ),
            (),
        )

    expected_digests = [
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
        for key_bytes in secret_bytes_list
    ]

    # Constant-time comparison across ALL (secret, v1) pairs with zero early exit.
    matched = 0
    matched_index: int | None = None
    matched_secret_index: int | None = None
    matched_secret_indices: list[int] = []
    for secret_idx, expected_digest in enumerate(expected_digests):
        secret_matched = 0
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            if hmac.compare_digest(candidate_digest, expected_digest):
                matched |= 1
                secret_matched |= 1
                if matched_index is None:
                    matched_index = sig_idx
                    matched_secret_index = secret_idx
        if secret_matched == 1:
            matched_secret_indices.append(secret_idx)

    if matched == 1 and matched_index is not None:
        matched_secrets = tuple(
            secret_bytes_list[idx].decode("utf-8") for idx in matched_secret_indices
        )
        return (
            WebhookVerificationResult(
                valid=True,
                timestamp=parsed.timestamp,
                matched_index=matched_index,
                matched_secret_index=matched_secret_index,
                signature_count=len(parsed.signatures),
                skew_seconds=skew,
            ),
            matched_secrets,
        )

    return (
        WebhookVerificationResult(
            valid=False,
            reason="signature_mismatch",
            message="Webhook signature did not match payload.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        ),
        (),
    )


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify ``X-Webhook-Signature`` in constant time across ALL ``(secret, v1)`` pairs."""
    result, _ = verify_webhook_signature_with_matched_secrets(
        raw_body,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    return result


def verify_webhook_headers(
    raw_body: RawBodyInput,
    headers: HeaderInput,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Validate RFC 9110 webhook headers (rejecting aliases/duplicates), then verify signature."""
    try:
        sig_header = extract_webhook_signature_header(headers)
    except WebhookVerificationError as exc:
        return WebhookVerificationResult(
            valid=False,
            reason=exc.reason,
            message=str(exc),
        )
    return verify_webhook_signature_detailed(
        raw_body,
        sig_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> bool:
    """Return ``True`` iff ``X-Webhook-Signature`` verifies in constant time."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    ).valid


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    raise ValueError("JSON nesting depth exceeded.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key.")
        obj[key] = val
    return obj


def strict_json_loads(text: str, *, max_depth: int = MAX_WEBHOOK_JSON_DEPTH) -> Any:
    """Parse strict RFC 8259 JSON rejecting duplicate keys, NaN/Infinity, surrogates, and excess depth."""
    if not isinstance(text, str) or contains_lone_surrogate(text):
        raise ValueError("Invalid JSON text.")
    _check_json_depth(text, max_depth)
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
    )
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if contains_lone_surrogate(node):
                raise ValueError("Lone UTF-16 surrogate in JSON string.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for k, v in node.items():
                if isinstance(k, str) and contains_lone_surrogate(k):
                    raise ValueError("Lone UTF-16 surrogate in JSON key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def validate_webhook_envelope(
    parsed: Any,
    *,
    require_known_event_type: bool = False,
) -> dict[str, Any]:
    """Validate canonical Paymos webhook event envelope fields."""
    if not isinstance(parsed, dict):
        raise WebhookPayloadError("Webhook payload must be a JSON object.", reason="invalid_payload")

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if (
        not isinstance(event_id, str)
        or not event_id.strip()
        or len(event_id) > 256
        or contains_control_char(event_id)
    ):
        raise WebhookPayloadError("Webhook event_id must be a non-empty string without controls.")
    if (
        not isinstance(event_type, str)
        or not event_type.strip()
        or len(event_type) > 128
        or contains_control_char(event_type)
    ):
        raise WebhookPayloadError("Webhook event_type must be a non-empty string without controls.")
    if require_known_event_type and not is_webhook_event(event_type):
        raise WebhookPayloadError("Unsupported Paymos webhook event_type.")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise WebhookPayloadError("Webhook version must be a positive integer.")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at <= 0
        or occurred_at > MAX_UNIX_TIMESTAMP
    ):
        raise WebhookPayloadError("Webhook occurred_at must be a positive Unix timestamp.")
    if not isinstance(data, dict):
        raise WebhookPayloadError("Webhook data must be a JSON object.")

    return parsed


def _decode_and_validate_payload(
    raw_bytes: bytes,
    *,
    require_known_event_type: bool = False,
) -> dict[str, Any]:
    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WebhookPayloadError("Webhook body is not valid UTF-8.", reason="invalid_utf8") from exc

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = strict_json_loads(json_text, max_depth=MAX_WEBHOOK_JSON_DEPTH)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise WebhookPayloadError("Webhook body is not valid JSON.", reason="invalid_json") from exc

    return validate_webhook_envelope(parsed, require_known_event_type=require_known_event_type)


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    require_known_event_type: bool = False,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> dict[str, Any]:
    """Verify ``X-Webhook-Signature`` over exact raw bytes, then decode and validate event JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    if not result.valid:
        if result.reason == "payload_too_large":
            raise WebhookPayloadTooLargeError()
        raise WebhookVerificationError(
            result.message or "Webhook signature verification failed.",
            reason=result.reason or "invalid_signature",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise WebhookPayloadError("Webhook body must be valid UTF-8.", reason="invalid_utf8")
    return _decode_and_validate_payload(raw_bytes, require_known_event_type=require_known_event_type)


# ---------------------------------------------------------------------------
# aiohttp.web streaming body cap, handler helper, and verification middleware
# ---------------------------------------------------------------------------


def _validate_webhook_content_encoding(request: web.BaseRequest) -> None:
    """Reject any non-identity Content-Encoding header BEFORE reading body bytes."""
    for raw_val in request.headers.getall("Content-Encoding", ()):
        for part in str(raw_val).split(","):
            tok = part.strip().lower()
            if tok and tok != "identity":
                raise WebhookUnsupportedMediaTypeError()


async def read_limited_request_body(
    request: web.BaseRequest,
    *,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> bytes:
    """Stream an ``aiohttp.web`` request body via ``request.content.iter_chunked`` with strict size cap.

    Aborts immediately with :class:`WebhookPayloadTooLargeError` (HTTP 413)
    BEFORE full buffering if either ``Content-Length``, pre-read cached bytes,
    or streamed chunks exceed ``max_body_bytes``.
    """
    if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes < 1:
        raise ValueError("max_body_bytes must be a positive integer.")

    # Fast-fail on Content-Length header(s) before reading any chunk.
    for raw_cl in request.headers.getall("Content-Length", ()):
        stripped = raw_cl.strip()
        if stripped.isascii() and stripped.isdigit():
            significant = stripped.lstrip("0") or "0"
            if len(significant) > 18 or int(significant) > max_body_bytes:
                raise WebhookPayloadTooLargeError()

    # If an earlier middleware already called await request.read(), aiohttp caches
    # the exact wire bytes on request._read_bytes while draining request.content.
    cached_bytes = getattr(request, "_read_bytes", None)
    if cached_bytes is not None:
        if len(cached_bytes) > max_body_bytes:
            raise WebhookPayloadTooLargeError()
        return bytes(cached_bytes)

    buf = bytearray()
    chunk_size = min(_WEBHOOK_STREAM_CHUNK_BYTES, max_body_bytes + 1)
    try:
        async for chunk in request.content.iter_chunked(chunk_size):
            if len(buf) + len(chunk) > max_body_bytes:
                raise WebhookPayloadTooLargeError()
            buf.extend(chunk)
    except web.HTTPRequestEntityTooLarge as exc:
        raise WebhookPayloadTooLargeError() from exc
    except (aiohttp_http_exceptions.HttpProcessingError, aiohttp.ClientError) as exc:
        raise WebhookPayloadError(
            "Webhook request body framing is invalid.",
            reason="invalid_body_framing",
        ) from exc
    return bytes(buf)


async def parse_paymos_webhook(
    request: web.BaseRequest,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    require_known_event_type: bool = False,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> dict[str, Any]:
    """Verify and parse a Paymos webhook from an ``aiohttp.web.Request``.

    Enforces:
    1. Strict ``X-Webhook-Signature`` extraction via ``request.headers.getall``
       (rejects aliases, duplicate headers, invalid RFC 9110 header names, and
       malformed signature syntax) plus non-identity ``Content-Encoding`` rejection.
    2. Streaming body size cap (``1 MiB`` default) via ``request.content.iter_chunked``
       BEFORE full buffering (raises :class:`WebhookPayloadTooLargeError` / HTTP 413).
    3. Constant-time non-short-circuiting HMAC-SHA256 verification across all
       ``(secret, v1)`` pairs with primary + rotated ``previous_secret`` and
       ``0..86400s`` replay tolerance (raises :class:`WebhookVerificationError` / HTTP 401
       with zero secret-presence or timing oracles).
    4. Strict UTF-8 decoding, depth-bounded duplicate-key-rejecting JSON parsing,
       and Paymos envelope validation (raises :class:`WebhookPayloadError` / HTTP 400).
    """
    if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes < 1:
        raise ValueError("max_body_bytes must be a positive integer.")

    # Step 1: Validate headers, signature syntax, and Content-Encoding BEFORE reading body.
    sig_header = extract_aiohttp_webhook_signature_header(request)
    if parse_webhook_signature_header(sig_header) is None:
        raise WebhookVerificationError(
            "Webhook signature verification failed.",
            reason="invalid_signature",
        )
    _validate_webhook_content_encoding(request)

    # Step 2: Enforce streaming body cap BEFORE full buffering.
    raw_bytes = await read_limited_request_body(request, max_body_bytes=max_body_bytes)

    # Step 3: Constant-time verification (uniform error on failure; zero secret-presence oracle).
    result, matched_secrets = verify_webhook_signature_with_matched_secrets(
        raw_bytes,
        sig_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    if not result.valid:
        if result.reason == "payload_too_large":
            raise WebhookPayloadTooLargeError()
        raise WebhookVerificationError(
            "Webhook signature verification failed.",
            reason="invalid_signature",
        )

    # Step 4: Decode UTF-8, strict JSON, and Paymos webhook envelope.
    event = _decode_and_validate_payload(
        raw_bytes,
        require_known_event_type=require_known_event_type,
    )

    # Step 5: Enforce explicit whsec_live_/whsec_test_ matched secret vs strict boolean data.is_test parity
    # strictly BEFORE deduplication and downstream handler dispatch.
    validate_webhook_secret_environment_parity(event["data"], matched_secrets)

    request[PAYMOS_WEBHOOK_EVENT_KEY] = event
    request[PAYMOS_WEBHOOK_RAW_BODY_KEY] = raw_bytes
    request[PAYMOS_WEBHOOK_VERIFICATION_KEY] = result
    return event


def get_paymos_webhook_event(request: web.BaseRequest) -> dict[str, Any]:
    """Return the verified Paymos webhook event attached by middleware or :func:`parse_paymos_webhook`."""
    event = request.get(PAYMOS_WEBHOOK_EVENT_KEY)
    if not isinstance(event, dict):
        raise WebhookVerificationError(
            "No verified Paymos webhook event is attached to this request.",
            reason="missing_verified_event",
        )
    return event


def _normalize_middleware_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or contains_control_char(path):
        raise ValueError("Each webhook middleware path must start with '/' and contain no controls.")
    if "?" in path or "#" in path or ";" in path:
        raise ValueError("Webhook middleware paths must not contain '?', '#', or ';'.")
    stripped = path.rstrip("/")
    return (stripped or "/").lower()


def _strip_segment_matrix_params(path: str) -> str:
    return "/".join(seg.split(";", 1)[0] for seg in path.split("/"))


def _normalize_dot_path(path: str) -> str:
    collapsed = _MULTI_SLASH_RE.sub("/", path.lower())
    normed = posixpath.normpath(collapsed)
    if not normed.startswith("/"):
        normed = "/" + normed
    return normed.rstrip("/") or "/"


def _evaluate_path_candidate(
    candidate: str,
    normalized_targets: frozenset[str],
) -> tuple[bool, bool]:
    if not candidate:
        return (False, False)
    direct = (candidate.rstrip("/") or "/").lower()
    has_matrix = ";" in candidate
    has_multi_slash = "//" in candidate
    has_dot_seg = any(seg in (".", "..") for seg in candidate.split("/"))

    no_matrix = _strip_segment_matrix_params(candidate)
    norm_before_matrix = _normalize_dot_path(candidate)
    norm_after_matrix = _normalize_dot_path(no_matrix)
    norm_matrix_after_dot = _normalize_dot_path(_strip_segment_matrix_params(norm_before_matrix))
    no_matrix_direct = (no_matrix.rstrip("/") or "/").lower()

    forms = (
        direct,
        norm_before_matrix,
        no_matrix_direct,
        norm_after_matrix,
        norm_matrix_after_dot,
    )
    if any(form in normalized_targets for form in forms):
        had_smuggling = (
            has_matrix or has_multi_slash or has_dot_seg or (direct not in normalized_targets)
        )
        return (True, had_smuggling)
    return (False, False)


def _raw_path_could_target_protected(
    raw_path: str,
    normalized_targets: frozenset[str],
) -> bool:
    """Return ``True`` only if an undecodable/over-encoded raw path plausibly targets a protected route."""
    before_pct = raw_path.split("%", 1)[0]
    cleaned_prefix = _strip_segment_matrix_params(before_pct).lower()
    collapsed_prefix = _MULTI_SLASH_RE.sub("/", cleaned_prefix)
    ends_with_slash = collapsed_prefix.endswith("/")
    normed_prefix = posixpath.normpath(collapsed_prefix) if collapsed_prefix else "/"
    if not normed_prefix.startswith("/"):
        normed_prefix = "/" + normed_prefix
    prefix_segs = [s for s in normed_prefix.split("/") if s]
    raw_lower = raw_path.lower()

    for target in normalized_targets:
        if target == "/":
            return True
        target_segs = [s for s in target.split("/") if s]
        if not prefix_segs:
            if any(f"/{seg}" in raw_lower for seg in target_segs):
                return True
            continue
        if len(prefix_segs) > len(target_segs):
            # Only matches if prefix already fully covers target (e.g. /webhooks/paymos/extra%ZZ)
            if prefix_segs[: len(target_segs)] == target_segs:
                return True
            continue
        complete_count = len(prefix_segs) if ends_with_slash else len(prefix_segs) - 1
        if all(prefix_segs[idx] == target_segs[idx] for idx in range(complete_count)):
            if ends_with_slash or target_segs[complete_count].startswith(prefix_segs[complete_count]):
                return True
    return False


def _request_matches_protected_paths(
    request: web.Request,
    normalized_targets: frozenset[str],
) -> tuple[bool, bool]:
    """Return ``(matched, path_attack_detected)`` inspecting ALL path candidates without hijacking unrelated routes."""
    matched = False
    attack_detected = False

    # 1. Check aiohttp-decoded request.path directly (NEVER run multi-pass percent-decode on it).
    m, atk = _evaluate_path_candidate(request.path, normalized_targets)
    matched |= m
    attack_detected |= atk

    # 2. Check matched route canonical path directly (NEVER run multi-pass percent-decode on it).
    match_info = getattr(request, "match_info", None)
    route = getattr(match_info, "route", None)
    resource = getattr(route, "resource", None)
    canonical = getattr(resource, "canonical", None)
    if isinstance(canonical, str) and canonical:
        m, atk = _evaluate_path_candidate(canonical, normalized_targets)
        matched |= m
        attack_detected |= atk

    # 3. Check raw wire path (before '?') directly AND across bounded multi-pass percent-decoding.
    raw_path_only = request.raw_path.split("?", 1)[0]
    m, atk = _evaluate_path_candidate(raw_path_only, normalized_targets)
    matched |= m
    attack_detected |= atk

    try:
        passes, exceeded = inspect_multi_pass_percent(raw_path_only)
    except ValueError:
        if matched or _raw_path_could_target_protected(raw_path_only, normalized_targets):
            return (True, True)
        return (False, False)

    if exceeded:
        if matched or _raw_path_could_target_protected(raw_path_only, normalized_targets):
            return (True, True)
        return (False, False)

    for idx, decoded_item in enumerate(passes):
        m, atk = _evaluate_path_candidate(decoded_item, normalized_targets)
        if m:
            matched = True
            if atk or idx > 0:
                attack_detected = True

    return (matched, attack_detected)


def paymos_webhook_middleware(
    secret: SecretInput | SecretResolver,
    *,
    previous_secret: str | None = None,
    paths: Sequence[str] | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    require_known_event_type: bool = False,
    deduplicator: WebhookDeduplicationStore | None = None,
    now_provider: Callable[[], int] | None = None,
) -> web.Middleware:
    """Create an ``aiohttp.web`` middleware verifying Paymos webhooks with RFC 9457 responses.

    When ``paths`` is provided (e.g. ``("/webhooks/paymos",)``), only matching
    routes are intercepted (checked across ``request.path``, routed canonical
    path, and raw wire path with up to 6 percent-decoded passes without
    affecting unrelated routes). When ``paths`` is ``None``, all requests
    entering the application/subapp are verified.
    """
    is_callable_secret = callable(secret)
    if not is_callable_secret:
        if _normalize_webhook_secrets(secret, previous_secret=previous_secret) is None:
            raise ValueError("At least one valid whsec_* webhook signing secret is required.")
    elif previous_secret is not None and previous_secret != "":
        validate_webhook_secret(previous_secret)

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        raise ValueError(
            f"tolerance_seconds must be an integer between "
            f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS}."
        )
    if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes < 1:
        raise ValueError("max_body_bytes must be a positive integer.")

    normalized_paths: frozenset[str] | None = None
    if paths is not None:
        if isinstance(paths, (str, bytes, bytearray)) or not isinstance(paths, Sequence) or not paths:
            raise ValueError("paths must be a non-empty sequence of URL paths starting with '/'.")
        normalized_paths = frozenset(_normalize_middleware_path(p) for p in paths)

    @web.middleware
    async def _middleware(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        if normalized_paths is not None:
            matched, attack_detected = _request_matches_protected_paths(request, normalized_paths)
            if not matched:
                return await handler(request)
            if attack_detected:
                return webhook_error_to_response(
                    WebhookVerificationError("Webhook signature verification failed.")
                )

        if request.method != "POST":
            return webhook_error_to_response(WebhookMethodNotAllowedError())

        # Validate signature header presence/syntax and Content-Encoding BEFORE invoking
        # any callable secret resolver so unauthenticated junk cannot amplify DB/KMS lookups.
        try:
            pre_sig = extract_aiohttp_webhook_signature_header(request)
            if parse_webhook_signature_header(pre_sig) is None:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="invalid_signature",
                )
            _validate_webhook_content_encoding(request)
        except WebhookError as exc:
            return webhook_error_to_response(exc)

        resolved_secret: SecretInput | None
        if is_callable_secret:
            try:
                maybe_secret = secret(request)  # type: ignore[operator]
                if inspect.isawaitable(maybe_secret):
                    resolved_secret = await maybe_secret
                else:
                    resolved_secret = maybe_secret
            except Exception:
                # Fail closed with uniform 401 and zero secret-presence oracle.
                resolved_secret = None
        else:
            resolved_secret = secret  # type: ignore[assignment]

        now_seconds = now_provider() if now_provider is not None else None
        try:
            event = await parse_paymos_webhook(
                request,
                resolved_secret,
                previous_secret=previous_secret,
                tolerance_seconds=tolerance_seconds,
                now_seconds=now_seconds,
                require_known_event_type=require_known_event_type,
                max_body_bytes=max_body_bytes,
            )
        except WebhookError as exc:
            return webhook_error_to_response(exc)

        acquired_new = False
        if deduplicator is not None:
            event_id = event["event_id"]
            try_acquire_fn = getattr(deduplicator, "try_acquire", None)
            if callable(try_acquire_fn):
                acquired_new = bool(try_acquire_fn(event_id))
                request[PAYMOS_WEBHOOK_IS_DUPLICATE_KEY] = not acquired_new
            else:
                if deduplicator.seen(event_id):
                    request[PAYMOS_WEBHOOK_IS_DUPLICATE_KEY] = True
                else:
                    deduplicator.mark(event_id)
                    acquired_new = True
                    request[PAYMOS_WEBHOOK_IS_DUPLICATE_KEY] = False

        try:
            response = await handler(request)
        except web.HTTPException as exc:
            if acquired_new and deduplicator is not None and exc.status >= 500:
                deduplicator.unmark(event["event_id"])
            raise
        except BaseException:
            if acquired_new and deduplicator is not None:
                deduplicator.unmark(event["event_id"])
            raise
        if acquired_new and deduplicator is not None and response.status >= 500:
            deduplicator.unmark(event["event_id"])
        return response

    return _middleware


class WebhookDeduplicationStore(Protocol):
    """Protocol for ``event_id`` deduplication backends."""

    def seen(self, event_id: str) -> bool: ...

    def mark(self, event_id: str) -> None: ...

    def unmark(self, event_id: str) -> None: ...


class EventDeduplicator:
    """Thread-safe bounded LRU+TTL ``event_id`` deduplication store."""

    def __init__(
        self,
        *,
        max_entries: int = 10_000,
        ttl_seconds: float = 86_400.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
        ):
            raise ValueError("ttl_seconds must be a positive finite number.")
        self._max_entries = max_entries
        self._ttl_seconds = float(ttl_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._entries: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def _evict_expired_locked(self, now: float) -> None:
        cutoff = now - self._ttl_seconds
        while self._entries:
            oldest_key, oldest_ts = next(iter(self._entries.items()))
            if oldest_ts <= cutoff:
                self._entries.pop(oldest_key, None)
            else:
                break

    def seen(self, event_id: str) -> bool:
        if not isinstance(event_id, str) or not event_id:
            return False
        now = self._clock()
        with self._lock:
            self._evict_expired_locked(now)
            ts = self._entries.get(event_id)
            if ts is None:
                return False
            if now - ts >= self._ttl_seconds:
                self._entries.pop(event_id, None)
                return False
            return True

    def mark(self, event_id: str) -> None:
        if not isinstance(event_id, str) or not event_id:
            return
        now = self._clock()
        with self._lock:
            self._evict_expired_locked(now)
            self._entries[event_id] = now
            self._entries.move_to_end(event_id)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def unmark(self, event_id: str) -> None:
        if not isinstance(event_id, str) or not event_id:
            return
        with self._lock:
            self._entries.pop(event_id, None)

    def try_acquire(self, event_id: str) -> bool:
        """Atomically mark ``event_id`` if unseen; return ``True`` if newly acquired."""
        if not isinstance(event_id, str) or not event_id:
            return False
        now = self._clock()
        with self._lock:
            self._evict_expired_locked(now)
            ts = self._entries.get(event_id)
            if ts is not None and (now - ts) < self._ttl_seconds:
                return False
            self._entries[event_id] = now
            self._entries.move_to_end(event_id)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True

    def __len__(self) -> int:
        with self._lock:
            self._evict_expired_locked(self._clock())
            return len(self._entries)
