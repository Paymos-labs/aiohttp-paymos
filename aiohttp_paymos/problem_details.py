"""Canonical RFC 9457 Problem Details representation, parser, and aiohttp.web response helper.

Always preserves top-level ``detail``, ``code``, and ``field`` separately from
the per-field ``errors`` list (never promotes an individual field error into
top-level attributes) and emits strict security headers:
- ``Content-Type: application/problem+json; charset=utf-8``
- ``X-Content-Type-Options: nosniff``
- ``Cache-Control: no-store``
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from aiohttp import web

from .redactor import (
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_and_truncate,
    redact_secrets,
)
from .validation import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    ERROR_CODES_DOCS_URL,
    HTTP_STATUS_TITLES,
    PROBLEM_CONTENT_TYPE,
    PROBLEM_TYPE_PREFIX,
    http_error_category,
    inspect_multi_pass_percent,
    validate_api_path,
)

__all__ = (
    "MAX_FIELD_ERRORS",
    "MAX_PROBLEM_BODY_BYTES",
    "MAX_TEXT_LENGTH",
    "FieldError",
    "ProblemDetails",
    "build_problem_details",
    "default_code_for_status",
    "default_title_for_status",
    "is_safe_code",
    "is_valid_type_uri",
    "parse_problem_details",
    "parse_problem_details_or_fallback",
    "problem_response_headers",
    "problem_to_aiohttp_response",
    "problem_type_uri",
)

MAX_FIELD_ERRORS = 50
MAX_TEXT_LENGTH = 512
MAX_PROBLEM_BODY_BYTES = DEFAULT_MAX_WEBHOOK_BODY_BYTES

_VALID_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}\Z", re.ASCII)
_SAFE_FRAGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
_SENSITIVE_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-webhook-signature|x-.*(?:secret|token|key|signature))\Z",
    re.IGNORECASE | re.ASCII,
)


def is_safe_code(code: Any, secrets: Sequence[str] = ()) -> bool:
    """Return ``True`` iff ``code`` matches ``^[a-z0-9][a-z0-9_.-]{0,63}$`` with no secrets."""
    if not isinstance(code, str) or not _VALID_CODE_RE.fullmatch(code):
        return False
    if contains_anchored_secret_prefix(code):
        return False
    return redact_secrets(code, secrets) == code


def is_valid_type_uri(uri: Any, secrets: Sequence[str] = ()) -> bool:
    """Return ``True`` iff ``uri`` is ``about:blank`` or a safe ``https://paymos.io/...`` URI."""
    if not isinstance(uri, str) or not uri or len(uri) > MAX_TEXT_LENGTH:
        return False
    if uri == "about:blank":
        return True
    if not uri.isascii() or contains_control_char(uri):
        return False
    if any(ch in uri for ch in ("\\", "@", "?", " ", "\t", ";")):
        return False
    if not uri.startswith("https://paymos.io"):
        return False

    rest = uri[len("https://paymos.io") :]
    if rest == "":
        path_part = "/"
        fragment_part: str | None = None
    elif rest.startswith("/"):
        if "#" in rest:
            path_part, fragment_part = rest.split("#", 1)
        else:
            path_part, fragment_part = rest, None
    elif rest.startswith("#"):
        path_part, fragment_part = "/", rest[1:]
    else:
        return False

    parsed = urlsplit(uri)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "paymos.io"
        or parsed.port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query != ""
    ):
        return False

    try:
        validate_api_path(path_part)
    except ValueError:
        return False

    if fragment_part is not None and not _SAFE_FRAGMENT_RE.fullmatch(fragment_part):
        return False

    try:
        passes, exceeded = inspect_multi_pass_percent(uri)
    except ValueError:
        return False
    if exceeded:
        return False
    for candidate in passes:
        if (
            contains_control_char(candidate)
            or contains_anchored_secret_prefix(candidate)
            or redact_secrets(candidate, secrets) != candidate
        ):
            return False
    return True


def problem_type_uri(code: str | None) -> str:
    """Return ``https://paymos.io/docs/errors/codes#<code>`` or the docs base URL."""
    if code is not None and is_safe_code(code):
        return f"{PROBLEM_TYPE_PREFIX}{code}"
    return ERROR_CODES_DOCS_URL


def default_code_for_status(status: int) -> str:
    """Return canonical Paymos error code for an HTTP status code."""
    mapped = http_error_category(status)
    if mapped is not None:
        return mapped
    return {
        405: "method_not_allowed",
        413: "payload_too_large",
        415: "unsupported_media_type",
        422: "validation",
        502: "bad_gateway",
        504: "request_timeout",
    }.get(status, "api_error")


def default_title_for_status(status: int) -> str:
    """Return a fixed safe human-readable title for an HTTP status code."""
    return HTTP_STATUS_TITLES.get(status, "Paymos API Error")


def problem_response_headers(
    extra_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return mandatory RFC 9457 Problem Details HTTP response headers."""
    headers: dict[str, str] = {
        "Content-Type": PROBLEM_CONTENT_TYPE,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    if extra_headers:
        for key, value in extra_headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            if not _RFC9110_HEADER_NAME_RE.fullmatch(key):
                continue
            if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
                continue
            lower_key = key.lower()
            if lower_key in ("content-type", "x-content-type-options", "cache-control"):
                continue
            if _SENSITIVE_HEADER_RE.match(lower_key):
                continue
            headers[key] = redact_secrets(value)
    return headers


@dataclass(frozen=True)
class FieldError:
    """Individual field validation error inside an RFC 9457 ``errors`` array."""

    code: str
    message: str
    field: str | None = None

    def __post_init__(self) -> None:
        if not is_safe_code(self.code):
            raise ValueError(
                "FieldError.code must match ^[a-z0-9][a-z0-9_.-]{0,63}$ without secrets."
            )
        if contains_lone_surrogate(self.message) or contains_lone_surrogate(self.field):
            raise ValueError("FieldError text fields must be valid UTF-8.")
        cleaned_msg = redact_and_truncate(self.message, 240)
        if not cleaned_msg:
            raise ValueError("FieldError.message must not be blank.")
        object.__setattr__(self, "message", cleaned_msg)
        if self.field is not None:
            cleaned_field = redact_and_truncate(self.field, 128)
            object.__setattr__(self, "field", cleaned_field or None)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"code": self.code}
        if self.field is not None:
            result["field"] = self.field
        result["message"] = self.message
        return result


@dataclass(frozen=True)
class ProblemDetails:
    """Canonical RFC 9457 Problem Details payload with fail-closed secret redaction."""

    type: str
    title: str
    status: int
    detail: str
    code: str | None = None
    field: str | None = None
    instance: str | None = None
    trace_id: str | None = None
    errors: tuple[FieldError, ...] = ()

    def __post_init__(self) -> None:
        if (
            isinstance(self.status, bool)
            or not isinstance(self.status, int)
            or not (400 <= self.status <= 599)
        ):
            raise ValueError("ProblemDetails.status must be an integer between 400 and 599.")
        if not is_valid_type_uri(self.type):
            raise ValueError(
                "ProblemDetails.type must be 'about:blank' or a safe https://paymos.io/... URI."
            )
        if self.code is not None and not is_safe_code(self.code):
            raise ValueError("ProblemDetails.code is invalid or contains credentials.")
        for candidate in (self.title, self.detail, self.field, self.instance, self.trace_id):
            if contains_lone_surrogate(candidate):
                raise ValueError("ProblemDetails text fields must be valid UTF-8.")

        safe_title = redact_and_truncate(self.title, 160) or default_title_for_status(self.status)
        safe_detail = redact_and_truncate(self.detail, MAX_TEXT_LENGTH) or safe_title
        safe_field = redact_and_truncate(self.field, 128) if self.field is not None else ""
        safe_instance = redact_and_truncate(self.instance, 256) if self.instance is not None else ""
        safe_trace_id = redact_and_truncate(self.trace_id, 128) if self.trace_id is not None else ""

        object.__setattr__(self, "title", safe_title)
        object.__setattr__(self, "detail", safe_detail)
        object.__setattr__(self, "field", safe_field or None)
        object.__setattr__(self, "instance", safe_instance or None)
        object.__setattr__(self, "trace_id", safe_trace_id or None)

        if len(self.errors) > MAX_FIELD_ERRORS:
            raise ValueError(f"ProblemDetails.errors cannot exceed {MAX_FIELD_ERRORS} entries.")
        validated_errors: list[FieldError] = []
        for entry in self.errors:
            if not isinstance(entry, FieldError):
                raise TypeError("Each entry in ProblemDetails.errors must be a FieldError.")
            validated_errors.append(entry)
        object.__setattr__(self, "errors", tuple(validated_errors))

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.type,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
        }
        if self.code is not None:
            payload["code"] = self.code
        if self.field is not None:
            payload["field"] = self.field
        if self.instance is not None:
            payload["instance"] = self.instance
        if self.trace_id is not None:
            payload["trace_id"] = self.trace_id
        if self.errors:
            payload["errors"] = [item.to_dict() for item in self.errors]
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=False)

    def to_http_response(
        self,
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[str, int, dict[str, str]]:
        """Serialize to ``(json_body, status_code, headers)`` with RFC 9457 headers."""
        return (self.to_json(), self.status, problem_response_headers(extra_headers))

    def to_aiohttp_response(
        self,
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> web.Response:
        """Build an ``aiohttp.web.Response`` with RFC 9457 ``application/problem+json`` and security headers."""
        return problem_to_aiohttp_response(self, extra_headers=extra_headers)

    def to_safe_summary(self) -> str:
        """Format a safe single-line summary keeping top-level fields separate from field errors."""
        parts = [f"HTTP {self.status}"]
        if self.code:
            parts.append(f"[{self.code}]")
        parts.append(self.detail or self.title)
        summary = " ".join(parts)
        if self.field:
            summary += f" (field: {self.field})"
        elif self.errors:
            count = len(self.errors)
            noun = "field error" if count == 1 else "field errors"
            summary += f" ({count} {noun})"
        return summary


def problem_to_aiohttp_response(
    problem: ProblemDetails,
    *,
    extra_headers: Mapping[str, str] | None = None,
) -> web.Response:
    """Convert a :class:`ProblemDetails` instance into an ``aiohttp.web.Response``."""
    body_bytes = problem.to_json().encode("utf-8")
    headers = problem_response_headers(extra_headers)
    return web.Response(
        status=problem.status,
        body=body_bytes,
        headers=headers,
    )


def build_problem_details(
    status: int,
    code: str,
    detail: str,
    *,
    title: str | None = None,
    field: str | None = None,
    instance: str | None = None,
    trace_id: str | None = None,
    errors: Sequence[FieldError] = (),
    secrets: Sequence[str] = (),
) -> ProblemDetails:
    """Build a sanitized local RFC 9457 ``ProblemDetails`` payload."""
    if isinstance(status, bool) or not isinstance(status, int) or not (400 <= status <= 599):
        raise ValueError("ProblemDetails status must be between 400 and 599.")
    safe_code = code if is_safe_code(code, secrets) else default_code_for_status(status)
    safe_title = redact_and_truncate(title or default_title_for_status(status), 160, secrets)
    safe_detail = redact_and_truncate(detail, MAX_TEXT_LENGTH, secrets) or safe_title
    safe_field = redact_and_truncate(field, 128, secrets) if field is not None else None
    safe_instance = redact_and_truncate(instance, 256, secrets) if instance is not None else None
    safe_trace_id = redact_and_truncate(trace_id, 128, secrets) if trace_id is not None else None
    sanitized_errors: list[FieldError] = []
    for entry in errors:
        if not isinstance(entry, FieldError):
            raise TypeError("Each entry in errors must be a FieldError.")
        safe_err_code = (
            entry.code if is_safe_code(entry.code, secrets) else default_code_for_status(status)
        )
        safe_err_msg = (
            redact_and_truncate(entry.message, 240, secrets) or default_title_for_status(status)
        )
        safe_err_field = (
            redact_and_truncate(entry.field, 128, secrets) if entry.field is not None else None
        )
        sanitized_errors.append(
            FieldError(
                code=safe_err_code,
                message=safe_err_msg,
                field=safe_err_field or None,
            )
        )
    return ProblemDetails(
        type=problem_type_uri(safe_code),
        title=safe_title,
        status=status,
        detail=safe_detail,
        code=safe_code,
        field=safe_field or None,
        instance=safe_instance or None,
        trace_id=safe_trace_id or None,
        errors=tuple(sanitized_errors),
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def parse_problem_details(
    raw_body: str | None,
    *,
    expected_status: int | None = None,
    secrets: Sequence[str] = (),
) -> ProblemDetails | None:
    """Strictly parse a Paymos RFC 9457 Problem Details JSON body.

    Preserves top-level ``detail``, ``code``, and ``field`` separately from the
    per-field ``errors`` list. Returns ``None`` if malformed, oversized, or
    status-mismatched.
    """
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    if len(raw_body) > MAX_PROBLEM_BODY_BYTES:
        return None
    try:
        if len(raw_body.encode("utf-8")) > MAX_PROBLEM_BODY_BYTES:
            return None
    except UnicodeEncodeError:
        return None

    if expected_status is not None and (
        isinstance(expected_status, bool)
        or not isinstance(expected_status, int)
        or not (400 <= expected_status <= 599)
    ):
        return None

    try:
        parsed = json.loads(raw_body, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    raw_status = parsed.get("status")
    body_status: int | None = None
    if raw_status is not None:
        if (
            isinstance(raw_status, bool)
            or not isinstance(raw_status, int)
            or not (400 <= raw_status <= 599)
        ):
            return None
        body_status = raw_status
        if expected_status is not None and body_status != expected_status:
            return None

    resolved_status = body_status if body_status is not None else expected_status
    if resolved_status is None or not (400 <= resolved_status <= 599):
        return None

    raw_type = parsed.get("type")
    if raw_type is None:
        resolved_type = "about:blank"
    elif isinstance(raw_type, str) and is_valid_type_uri(raw_type, secrets):
        resolved_type = raw_type
    else:
        return None

    raw_code = parsed.get("code")
    if raw_code is None:
        resolved_code: str | None = None
    elif isinstance(raw_code, str) and is_safe_code(raw_code, secrets):
        resolved_code = raw_code
    else:
        return None

    raw_title = parsed.get("title")
    raw_detail = parsed.get("detail")
    raw_field = parsed.get("field")
    raw_instance = parsed.get("instance")
    raw_trace_id = parsed.get("trace_id")

    for opt in (raw_title, raw_detail, raw_field, raw_instance, raw_trace_id):
        if opt is not None and not isinstance(opt, str):
            return None

    cleaned_title = redact_and_truncate(raw_title, 160, secrets) if raw_title is not None else ""
    cleaned_detail = (
        redact_and_truncate(raw_detail, MAX_TEXT_LENGTH, secrets) if raw_detail is not None else ""
    )
    cleaned_field = redact_and_truncate(raw_field, 128, secrets) if raw_field is not None else ""
    cleaned_instance = (
        redact_and_truncate(raw_instance, 256, secrets) if raw_instance is not None else ""
    )
    cleaned_trace_id = (
        redact_and_truncate(raw_trace_id, 128, secrets) if raw_trace_id is not None else ""
    )

    raw_errors = parsed.get("errors")
    field_errors: list[FieldError] = []
    if raw_errors is not None:
        if not isinstance(raw_errors, list):
            return None
        for item in raw_errors:
            if len(field_errors) >= MAX_FIELD_ERRORS:
                break
            if not isinstance(item, dict):
                return None
            e_code = item.get("code")
            e_msg = item.get("message")
            e_field = item.get("field")
            if not isinstance(e_code, str) or not isinstance(e_msg, str):
                return None
            if e_field is not None and not isinstance(e_field, str):
                return None
            if not is_safe_code(e_code, secrets):
                return None
            cleaned_msg = redact_and_truncate(e_msg, 240, secrets)
            if not cleaned_msg:
                return None
            cleaned_efield = (
                redact_and_truncate(e_field, 128, secrets) if e_field is not None else ""
            )
            field_errors.append(
                FieldError(
                    code=e_code,
                    field=cleaned_efield or None,
                    message=cleaned_msg,
                )
            )

    has_marker = bool(cleaned_title or cleaned_detail or resolved_code is not None or field_errors)
    if not has_marker:
        return None

    safe_title = cleaned_title or default_title_for_status(resolved_status)
    safe_detail = cleaned_detail or safe_title
    return ProblemDetails(
        type=resolved_type,
        title=safe_title,
        status=resolved_status,
        detail=safe_detail,
        code=resolved_code,
        field=cleaned_field or None,
        instance=cleaned_instance or None,
        trace_id=cleaned_trace_id or None,
        errors=tuple(field_errors),
    )


def parse_problem_details_or_fallback(
    http_status: int,
    raw_body: str | None,
    *,
    secrets: Sequence[str] = (),
) -> ProblemDetails:
    """Parse RFC 9457 Problem Details or synthesize a safe fixed fallback without leaking raw bodies."""
    base_status = (
        http_status
        if (
            isinstance(http_status, int)
            and not isinstance(http_status, bool)
            and 400 <= http_status <= 599
        )
        else 502
    )
    strict = parse_problem_details(raw_body, expected_status=base_status, secrets=secrets)
    if strict is not None:
        return strict

    if isinstance(raw_body, str) and raw_body.strip() and len(raw_body) <= MAX_PROBLEM_BODY_BYTES:
        try:
            parsed = json.loads(raw_body, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            raw_title = parsed.get("title") if isinstance(parsed.get("title"), str) else None
            raw_detail = parsed.get("detail") if isinstance(parsed.get("detail"), str) else None
            raw_code = parsed.get("code") if isinstance(parsed.get("code"), str) else None
            raw_type = parsed.get("type") if isinstance(parsed.get("type"), str) else None
            raw_field = parsed.get("field") if isinstance(parsed.get("field"), str) else None
            raw_trace_id = (
                parsed.get("trace_id") if isinstance(parsed.get("trace_id"), str) else None
            )

            cleaned_title = redact_and_truncate(raw_title, 160, secrets) if raw_title else ""
            cleaned_detail = (
                redact_and_truncate(raw_detail, MAX_TEXT_LENGTH, secrets) if raw_detail else ""
            )
            cleaned_field = redact_and_truncate(raw_field, 128, secrets) if raw_field else ""
            cleaned_trace_id = (
                redact_and_truncate(raw_trace_id, 128, secrets) if raw_trace_id else ""
            )

            field_errors: list[FieldError] = []
            raw_errors = parsed.get("errors")
            if isinstance(raw_errors, list):
                for item in raw_errors:
                    if len(field_errors) >= MAX_FIELD_ERRORS:
                        break
                    if not isinstance(item, dict):
                        continue
                    e_code = item.get("code")
                    e_msg = item.get("message")
                    e_field = item.get("field")
                    if isinstance(e_code, str) and isinstance(e_msg, str):
                        cleaned_msg = redact_and_truncate(e_msg, 240, secrets)
                        if not cleaned_msg:
                            continue
                        safe_e_code = (
                            e_code
                            if is_safe_code(e_code, secrets)
                            else default_code_for_status(base_status)
                        )
                        cleaned_efield = (
                            redact_and_truncate(e_field, 128, secrets)
                            if isinstance(e_field, str)
                            else ""
                        )
                        field_errors.append(
                            FieldError(
                                code=safe_e_code,
                                field=cleaned_efield or None,
                                message=cleaned_msg,
                            )
                        )

            if cleaned_title or cleaned_detail or is_safe_code(raw_code, secrets) or field_errors:
                safe_code = (
                    raw_code
                    if is_safe_code(raw_code, secrets)
                    else default_code_for_status(base_status)
                )
                safe_type = (
                    raw_type
                    if is_valid_type_uri(raw_type, secrets)
                    else problem_type_uri(safe_code)
                )
                safe_title = cleaned_title or default_title_for_status(base_status)
                safe_detail = cleaned_detail or safe_title
                return ProblemDetails(
                    type=safe_type,
                    title=safe_title,
                    status=base_status,
                    detail=safe_detail,
                    code=safe_code,
                    field=cleaned_field or None,
                    trace_id=cleaned_trace_id or None,
                    errors=tuple(field_errors),
                )

    fallback_code = default_code_for_status(base_status)
    fallback_title = default_title_for_status(base_status)
    return ProblemDetails(
        type=problem_type_uri(fallback_code),
        title=fallback_title,
        status=base_status,
        detail=f"Paymos API returned HTTP {base_status} ({fallback_title}).",
        code=fallback_code,
    )
