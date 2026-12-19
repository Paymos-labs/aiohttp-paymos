"""Async aiohttp client for the Paymos Merchant API v1.

Security & reliability guarantees:
- Wraps a managed or caller-injected ``aiohttp.ClientSession`` (never closes
  caller-injected sessions; managed sessions use ``trust_env=False`` and
  ``DummyCookieJar`` so environment proxies/cookies cannot intercept signed requests).
- Single locked production/sandbox API origin ``https://api.paymos.io`` (loopback
  ``http://127.0.0.1:<port>``, ``http://localhost:<port>``, and ``http://[::1]:<port>``
  require explicit ``allow_insecure_loopback=True`` for local tests only).
- NEVER follows HTTP redirects (``allow_redirects=False`` and ``3xx`` fail-closed
  immediately so signed ``Authorization`` headers never leave the locked origin).
- TLS 1.2+ with hostname verification enabled via ``ssl.create_default_context()``
  enforced on every HTTPS request.
- Monotonic wall-clock deadline enforced across connect, request send, response
  headers, EVERY streaming response body chunk read, and across retries including
  ``Retry-After`` waits.
- Bounded response size cap (default ``1 MiB``) enforced on ``Content-Length``
  AND during chunked streaming reads (defeating compressed/chunked memory bombs).
- Preserves exact RFC 3986 signed path and query bytes via ``yarl.URL(..., encoded=True)``.
- Strict route-vs-role/environment validation (``GET /v1/time`` unsigned;
  ``/v1/balances`` & ``/v1/withdrawals*`` require ``rk_*``; ``/v1/invoices*``,
  ``/v1/payment-channels*``, ``/v1/payment-channel-deposits*``, ``/v1/refunds*``
  require ``pk_*``; ``/v1/sandbox/*`` requires ``*_test_*``).
- Strict wire contracts:
  - ``GET /v1/balances`` requires top-level JSON array ``[{currency, available}]``
  - ``POST /v1/invoices`` strict 8-field allowlist + Hosted Checkout URL validation
  - ``GET /v1/invoices/{id}`` enforces ``inv_*`` prefix + Hosted Checkout URL validation
  - ``POST /v1/invoices/{id}/cancel`` requires ``{"reason": "..."}`` (1..500)
  - ``POST /v1/payment-channels`` strictly ``project_id`` + ``external_id`` ONLY (NO ``network``)
  - ``POST /v1/withdrawals`` rejects ``NEAR``/``SUI``, full token decimals (up to 18dp),
    ``external_order_id`` up to 200
  - ``POST /v1/refunds`` enforces ``inv_*`` prefix, server-calculated mode, rejects forbidden fields
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import ssl
import time
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, Overflow, localcontext
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from yarl import URL

from .auth import (
    canonicalize_query,
    is_unsigned_route,
    sign_request,
    utf16_len,
    validate_key_for_route,
)
from .problem_details import (
    ProblemDetails,
    parse_problem_details_or_fallback,
)
from .redactor import (
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_credential_pair,
)
from .validation import (
    API_BASE_URL,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    DEPOSIT_ONLY_NETWORKS,
    INVOICE_CREATE_ALLOWED_FIELDS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS,
    PAYMENT_CHANNEL_STATUSES,
    REFUND_MODES,
    SUPPORTED_CURRENCY_MINOR_UNITS,
    USER_AGENT,
    WITHDRAWAL_STATUSES,
    encode_path_segment,
    is_crypto_currency,
    is_deposit_network,
    is_supported_currency,
    is_withdrawal_network,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_invoice_id,
    validate_prefixed_invoice_id,
)

__all__ = (
    "DEFAULT_BASE_DELAY_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "MAX_ALLOWED_PAGES",
    "MAX_RETRY_DELAY_SECONDS",
    "MAX_SERVER_TIME_SECONDS",
    "MIN_SERVER_TIME_SECONDS",
    "PaymosAiohttpClient",
    "PaymosApiError",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosRedirectError",
    "PaymosResponseTooLargeError",
    "PaymosTimeoutError",
    "build_invoice_payload",
    "build_payment_channel_payload",
    "build_refund_payload",
    "build_withdrawal_payload",
    "format_amount_for_currency",
    "is_valid_decimal_amount",
    "is_valid_non_negative_decimal_amount",
    "validate_balances_response",
)

DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_ALLOWED_PAGES = 1000
_STREAM_CHUNK_BYTES = 8192

MIN_SERVER_TIME_SECONDS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_SERVER_TIME_SECONDS = 4_102_444_800  # 2100-01-01T00:00:00Z

_MAX_INT32 = 2_147_483_647
_MAX_CLIENT_ID_UTF16 = 200
_MAX_PRODUCT_TITLE_SCALARS = 200
_MAX_PRODUCT_DESCRIPTION_SCALARS = 2000
_MAX_CANCEL_REASON_UTF16 = 500
_MAX_REFUND_ORDER_ID_UTF16 = 200
_MAX_WITHDRAWAL_ORDER_ID_UTF16 = 200
_PRODUCT_ALLOWED_FIELDS = frozenset({"title", "quantity", "unit_amount", "description"})
_REFUND_ALLOWED_FIELDS = frozenset({"invoice_id", "mode", "external_order_id"})

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_CURRENCY_CODE_RE = re.compile(r"^[A-Z0-9]{2,16}\Z", re.ASCII)
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\Z", re.ASCII)
_POSITIVE_DIGIT_RE = re.compile(r"[1-9]", re.ASCII)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_WITHDRAWAL_STATUS_SET = frozenset(WITHDRAWAL_STATUSES)
_PAYMENT_CHANNEL_STATUS_SET = frozenset(PAYMENT_CHANNEL_STATUSES)
_REFUND_MODE_SET = frozenset(REFUND_MODES)
_DEPOSIT_ONLY_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_X_HEADER_PREFIX = "x-"
_FORBIDDEN_SESSION_HEADERS = frozenset(
    {
        "authorization",
        "x-request-timestamp",
        "cookie",
        "proxy-authorization",
        "host",
        f"{_X_HEADER_PREFIX}api-key",
        "x-webhook-signature",
        "content-length",
        "transfer-encoding",
    }
)


class PaymosError(Exception):
    """Base exception for all ``aiohttp-paymos`` client errors (always secret-redacted)."""

    def __init__(self, message: str, *, secrets: Sequence[str] = ()) -> None:
        super().__init__(redact_secrets(str(message), secrets))


class PaymosConfigurationError(PaymosError):
    """Raised when credentials, origin, session, route policy, or request arguments are invalid."""


class PaymosTimeoutError(PaymosError):
    """Raised when a Paymos API request exceeds its monotonic wall-clock deadline."""


class PaymosRedirectError(PaymosError):
    """Raised when the upstream endpoint returns an HTTP 3xx redirect (never followed)."""

    def __init__(self, status: int) -> None:
        super().__init__(f"Paymos API rejected unexpected HTTP redirect ({status}).")
        self.status = status


class PaymosResponseTooLargeError(PaymosError):
    """Raised when an upstream HTTP response exceeds ``max_response_bytes``."""


class PaymosApiError(PaymosError):
    """Represents a non-2xx HTTP response returned by the Paymos Merchant API."""

    def __init__(
        self,
        status: int,
        raw_body: str,
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.status = status
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        self.problem: ProblemDetails = parse_problem_details_or_fallback(
            status,
            raw_body,
            secrets=secrets,
        )
        self.code: str | None = self.problem.code
        self.field: str | None = self.problem.field
        self.title: str = self.problem.title
        self.detail: str = self.problem.detail
        self.trace_id: str | None = self.problem.trace_id
        self.errors = self.problem.errors
        super().__init__(self.problem.to_safe_summary(), secrets=secrets)

    @property
    def retry_after_seconds(self) -> int | None:
        seconds = _parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)


@dataclass(frozen=True)
class _WireResponse:
    status: int
    body: str
    headers: Mapping[str, str]


def _parse_retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    value: str | None = None
    for key, raw in headers.items():
        if key.lower() == "retry-after":
            value = str(raw).strip()
            break
    if not value:
        return None
    if value.isascii() and value.isdigit():
        significant = value.lstrip("0") or "0"
        if len(significant) > 10:
            return MAX_RETRY_DELAY_SECONDS
        try:
            return float(int(significant))
        except (ValueError, OverflowError):
            return None
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_DEFAULT_SSL_CONTEXT = _build_ssl_context()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _validate_injected_session(session: aiohttp.ClientSession) -> None:
    if not isinstance(session, aiohttp.ClientSession):
        raise PaymosConfigurationError("session must be an aiohttp.ClientSession instance or None.")
    if getattr(session, "_base_url", None) is not None:
        raise PaymosConfigurationError(
            "Injected aiohttp.ClientSession must not set base_url; origin is locked by PaymosAiohttpClient."
        )
    if getattr(session, "_default_auth", None) is not None:
        raise PaymosConfigurationError(
            "Injected aiohttp.ClientSession must not configure default auth."
        )
    if bool(getattr(session, "trust_env", False)) or bool(getattr(session, "_trust_env", False)):
        raise PaymosConfigurationError(
            "Injected aiohttp.ClientSession must set trust_env=False so environment proxies or netrc "
            "cannot intercept signed Paymos requests."
        )
    if getattr(session, "_default_proxy", None) is not None:
        raise PaymosConfigurationError(
            "Injected aiohttp.ClientSession must not configure a default proxy."
        )
    if getattr(session, "_default_proxy_auth", None) is not None:
        raise PaymosConfigurationError(
            "Injected aiohttp.ClientSession must not configure default proxy authentication."
        )
    if not isinstance(getattr(session, "cookie_jar", None), aiohttp.DummyCookieJar):
        raise PaymosConfigurationError(
            "Injected aiohttp.ClientSession must use aiohttp.DummyCookieJar() to prevent cookie storage or replay."
        )
    session_headers = getattr(session, "headers", None)
    if session_headers:
        for header_name in session_headers.keys():
            if isinstance(header_name, str) and header_name.lower() in _FORBIDDEN_SESSION_HEADERS:
                raise PaymosConfigurationError(
                    "Injected aiohttp.ClientSession must not set default authentication, cookie, proxy, "
                    "host, or framing headers."
                )


def _create_managed_session(*, auto_decompress: bool) -> aiohttp.ClientSession:
    connector = aiohttp.TCPConnector(ssl=_DEFAULT_SSL_CONTEXT)
    return aiohttp.ClientSession(
        connector=connector,
        cookie_jar=aiohttp.DummyCookieJar(),
        auto_decompress=False,
        trust_env=False,
        raise_for_status=False,
    )


def _parse_content_encoding(headers: Any) -> str:
    tokens: list[str] = []
    for raw_val in headers.getall("Content-Encoding", ()):
        for part in str(raw_val).split(","):
            tok = part.strip().lower()
            if tok:
                tokens.append(tok)
    if not tokens:
        return "identity"
    if len(tokens) > 1:
        raise PaymosError("Unsupported stacked Content-Encoding in Paymos API response.")
    enc = tokens[0]
    if enc in ("identity", "gzip", "x-gzip", "deflate"):
        return enc
    raise PaymosError(f"Unsupported Content-Encoding in Paymos API response: {enc!r}.")


async def _execute_aiohttp_request(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    *,
    scheme: str,
    overall_deadline: float,
    max_response_bytes: int,
    auto_decompress: bool,
    monotonic: Callable[[], float],
) -> _WireResponse:
    """Execute one aiohttp request with zero redirects, TLS 1.2+, bounded decompression, and monotonic deadline."""
    if session.closed:
        raise PaymosError("aiohttp.ClientSession is closed.")

    rem = overall_deadline - monotonic()
    if rem <= 0.0:
        raise PaymosTimeoutError("Paymos API request exceeded overall wall-clock deadline.")

    send_headers = dict(headers)
    send_headers["Accept-Encoding"] = "gzip, deflate" if auto_decompress else "identity"

    target_url = URL(url, encoded=True)
    req_kwargs: dict[str, Any] = {
        "headers": send_headers,
        "data": body,
        "allow_redirects": False,
        "max_redirects": 0,
        "auto_decompress": False,
        "raise_for_status": False,
        "timeout": aiohttp.ClientTimeout(total=rem),
    }
    if scheme == "https":
        req_kwargs["ssl"] = _DEFAULT_SSL_CONTEXT

    try:
        resp = await asyncio.wait_for(
            session.request(method, target_url, **req_kwargs),
            timeout=rem,
        )
    except (asyncio.TimeoutError, TimeoutError) as exc:
        raise PaymosTimeoutError("Paymos API request timed out.") from exc

    completed_cleanly = False
    try:
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}

        # Never follow redirects; fail closed immediately before reading body.
        if 300 <= status <= 399:
            raise PaymosRedirectError(status)

        # Fast-fail if Content-Length exceeds max_response_bytes.
        for raw_cl in resp.headers.getall("Content-Length", ()):
            stripped_cl = raw_cl.strip()
            if stripped_cl.isascii() and stripped_cl.isdigit():
                significant = stripped_cl.lstrip("0") or "0"
                if len(significant) > 18 or int(significant) > max_response_bytes:
                    raise PaymosResponseTooLargeError(
                        f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                    )

        encoding = _parse_content_encoding(resp.headers)
        if encoding != "identity" and not auto_decompress:
            raise PaymosError(
                "Paymos API returned compressed Content-Encoding while auto_decompress=False."
            )

        decompressor: Any = None
        deflate_fallback_allowed = False
        deflate_probe = bytearray()
        if encoding in ("gzip", "x-gzip"):
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            decompressor = zlib.decompressobj(zlib.MAX_WBITS)
            deflate_fallback_allowed = True

        buf = bytearray()
        raw_bytes_read = 0
        while True:
            rem = overall_deadline - monotonic()
            if rem <= 0.0:
                raise PaymosTimeoutError("Paymos API request exceeded overall wall-clock deadline.")
            remaining_raw = (max_response_bytes + 1) - raw_bytes_read
            to_read = min(_STREAM_CHUNK_BYTES, remaining_raw)
            try:
                chunk = await asyncio.wait_for(resp.content.read(to_read), timeout=rem)
            except (asyncio.TimeoutError, TimeoutError) as exc:
                raise PaymosTimeoutError("Paymos API request exceeded wall-clock deadline.") from exc
            if not chunk:
                break
            raw_bytes_read += len(chunk)
            if raw_bytes_read > max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                )

            if decompressor is None:
                if len(buf) + len(chunk) > max_response_bytes:
                    raise PaymosResponseTooLargeError(
                        f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                    )
                buf.extend(chunk)
            else:
                remaining_out = (max_response_bytes + 1) - len(buf)
                if deflate_fallback_allowed:
                    deflate_probe.extend(chunk)
                try:
                    out = decompressor.decompress(chunk, remaining_out)
                except zlib.error as exc:
                    if deflate_fallback_allowed and len(buf) == 0:
                        deflate_fallback_allowed = False
                        replay_bytes = bytes(deflate_probe)
                        deflate_probe.clear()
                        decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                        try:
                            out = decompressor.decompress(replay_bytes, remaining_out)
                        except zlib.error as raw_exc:
                            raise PaymosError("Failed to decompress Paymos API response.") from raw_exc
                    else:
                        raise PaymosError("Failed to decompress Paymos API response.") from exc
                else:
                    if deflate_fallback_allowed and (len(out) > 0 or len(deflate_probe) >= 2):
                        deflate_fallback_allowed = False
                        deflate_probe.clear()
                if len(buf) + len(out) > max_response_bytes or decompressor.unconsumed_tail:
                    raise PaymosResponseTooLargeError(
                        f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                    )
                buf.extend(out)

            if monotonic() >= overall_deadline:
                raise PaymosTimeoutError("Paymos API request exceeded overall wall-clock deadline.")

        if decompressor is not None:
            try:
                tail = decompressor.flush()
            except zlib.error as exc:
                raise PaymosError("Failed to finish decompressing Paymos API response.") from exc
            if len(buf) + len(tail) > max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                )
            buf.extend(tail)
            if raw_bytes_read > 0 and not decompressor.eof:
                raise PaymosError("Paymos API returned a truncated compressed response.")
            if decompressor.unused_data:
                raise PaymosError("Paymos API returned unexpected trailing compressed data.")

        try:
            body_text = bytes(buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosError("Paymos API returned non-UTF-8 response bytes.") from exc

        completed_cleanly = True
        return _WireResponse(status=status, body=body_text, headers=resp_headers)
    finally:
        if completed_cleanly:
            resp.release()
        else:
            resp.close()


# ---------------------------------------------------------------------------
# Strict decimal & payload builders
# ---------------------------------------------------------------------------


def is_valid_non_negative_decimal_amount(value: Any) -> bool:
    """Validate a non-negative decimal string (1..20 integer digits, 0..18 fractional digits)."""
    return isinstance(value, str) and bool(_NON_NEGATIVE_DECIMAL_RE.fullmatch(value))


def is_valid_decimal_amount(value: Any) -> bool:
    """Validate a strictly positive decimal string without surrounding whitespace."""
    return is_valid_non_negative_decimal_amount(value) and bool(_POSITIVE_DIGIT_RE.search(value))


def _validate_bounded_decimal(dec: Decimal, *, field_name: str = "amount") -> Decimal:
    """Validate finite Decimal bounds (adjusted <= 20, frac <= 18, digits <= 38) before formatting."""
    if not dec.is_finite():
        raise PaymosConfigurationError(f"{field_name} must be a finite decimal number.")
    tup = dec.as_tuple()
    exp = tup.exponent
    if (
        not isinstance(exp, int)
        or exp < -18
        or exp > 20
        or len(tup.digits) > 38
        or dec.adjusted() > 20
    ):
        raise PaymosConfigurationError(
            f"{field_name} exceeds supported decimal precision or magnitude bounds."
        )
    return dec


def format_amount_for_currency(amount: Decimal | str | int, currency: str) -> str:
    """Format and validate a positive invoice amount to the exact minor units of ``currency``."""
    if not isinstance(currency, str) or not is_supported_currency(currency.strip().upper()):
        raise PaymosConfigurationError(
            "Unsupported currency: must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    clean_currency = currency.strip().upper()
    minor_units = SUPPORTED_CURRENCY_MINOR_UNITS[clean_currency]

    if isinstance(amount, bool):
        raise PaymosConfigurationError("amount must be a Decimal, str, or int (not bool).")
    if isinstance(amount, str):
        if not amount or amount != amount.strip() or not is_valid_decimal_amount(amount):
            raise PaymosConfigurationError("amount must be a strictly positive decimal string.")
        try:
            dec = Decimal(amount)
        except InvalidOperation as exc:
            raise PaymosConfigurationError("amount is not a valid decimal number.") from exc
    elif isinstance(amount, Decimal):
        dec = amount
    elif isinstance(amount, int):
        if amount <= 0 or amount >= 10**20:
            raise PaymosConfigurationError(
                "amount must be a positive integer within supported magnitude bounds."
            )
        dec = Decimal(amount)
    else:
        raise PaymosConfigurationError("amount must be a Decimal, str, or int.")

    dec = _validate_bounded_decimal(dec, field_name="amount")
    if dec <= 0:
        raise PaymosConfigurationError("amount must be strictly greater than zero.")

    quant = Decimal(1) if minor_units == 0 else Decimal(1).scaleb(-minor_units)
    try:
        with localcontext() as ctx:
            ctx.prec = 50
            normalized = dec.normalize()
            exponent = normalized.as_tuple().exponent
            if isinstance(exponent, int) and (-exponent) > minor_units:
                raise PaymosConfigurationError(
                    f"amount exceeds maximum {minor_units} decimal places for {clean_currency}."
                )
            formatted = f"{dec.quantize(quant):f}"
    except (InvalidOperation, Overflow) as exc:
        raise PaymosConfigurationError("amount could not be formatted within decimal bounds.") from exc

    if not is_valid_decimal_amount(formatted):
        raise PaymosConfigurationError("Formatted amount is not a valid positive decimal string.")
    return formatted


def _format_withdrawal_amount(amount: Decimal | str | int) -> str:
    """Validate a positive withdrawal amount preserving full token precision (up to 18 decimals)."""
    if isinstance(amount, bool):
        raise PaymosConfigurationError("amount must be a Decimal, str, or int (not bool).")
    if isinstance(amount, str):
        if not is_valid_decimal_amount(amount):
            raise PaymosConfigurationError(
                "Withdrawal amount must be a strictly positive decimal string (up to 18 decimals)."
            )
        return amount
    if isinstance(amount, Decimal):
        dec = _validate_bounded_decimal(amount, field_name="Withdrawal amount")
        if dec <= 0:
            raise PaymosConfigurationError("Withdrawal amount must be strictly greater than zero.")
        try:
            with localcontext() as ctx:
                ctx.prec = 50
                formatted = f"{dec:f}"
        except (InvalidOperation, Overflow) as exc:
            raise PaymosConfigurationError(
                "Withdrawal amount could not be formatted within decimal bounds."
            ) from exc
        if not is_valid_decimal_amount(formatted):
            raise PaymosConfigurationError(
                "Withdrawal amount must be a positive decimal with at most 18 decimal places."
            )
        return formatted
    if isinstance(amount, int):
        if amount <= 0 or amount >= 10**20:
            raise PaymosConfigurationError(
                "Withdrawal amount must be a positive integer within supported magnitude bounds."
            )
        return str(amount)
    raise PaymosConfigurationError("Withdrawal amount must be a Decimal, str, or int.")


def _normalize_invoice_product(item: Any) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    extra_keys = set(item.keys()) - _PRODUCT_ALLOWED_FIELDS
    if extra_keys:
        raise PaymosConfigurationError(
            f"Unexpected invoice product field(s): {', '.join(sorted(str(k) for k in extra_keys))}."
        )

    raw_title = item.get("title")
    if (
        not isinstance(raw_title, str)
        or "\x00" in raw_title
        or contains_lone_surrogate(raw_title)
        or not raw_title.strip()
    ):
        raise PaymosConfigurationError("products[].title must be a non-empty UTF-8 string.")
    clean_title = raw_title.strip()
    if len(clean_title) > _MAX_PRODUCT_TITLE_SCALARS:
        raise PaymosConfigurationError(
            f"products[].title must be at most {_MAX_PRODUCT_TITLE_SCALARS} characters."
        )

    quantity = item.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or not (1 <= quantity <= _MAX_INT32):
        raise PaymosConfigurationError(
            f"products[].quantity must be an integer between 1 and {_MAX_INT32}."
        )

    unit_amount = item.get("unit_amount")
    if not is_valid_non_negative_decimal_amount(unit_amount):
        raise PaymosConfigurationError(
            "products[].unit_amount must be a non-negative decimal string without whitespace."
        )

    serialized: dict[str, Any] = {
        "title": clean_title,
        "quantity": quantity,
        "unit_amount": unit_amount,
    }

    description = item.get("description")
    if description is not None:
        if (
            not isinstance(description, str)
            or "\x00" in description
            or contains_lone_surrogate(description)
        ):
            raise PaymosConfigurationError("products[].description must be a valid UTF-8 string.")
        if len(description) > _MAX_PRODUCT_DESCRIPTION_SCALARS:
            raise PaymosConfigurationError(
                f"products[].description must be at most {_MAX_PRODUCT_DESCRIPTION_SCALARS} characters."
            )
        serialized["description"] = description

    return serialized


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\x00" in value
        or contains_control_char(value)
        or contains_lone_surrogate(value)
    ):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a non-empty valid string.")
    return value.strip()


def _optional_str_filter(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    return _require_non_empty_str(value, field_name)


def build_invoice_payload(
    *,
    project_id: str,
    amount: Decimal | str | int,
    currency: str,
    external_order_id: str,
    network: str | None = None,
    customer_fee_percent: int | None = None,
    client_id: str | None = None,
    products: Sequence[Mapping[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Validate and assemble a strict 8-field allowlisted ``POST /v1/invoices`` payload."""
    if extra:
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise PaymosConfigurationError(
            f"POST /v1/invoices enforces a strict 8-field allowlist (unexpected: {bad})."
        )
    clean_project = _require_non_empty_str(project_id, "project_id")
    clean_currency = _require_non_empty_str(currency, "currency").upper()
    if not is_supported_currency(clean_currency):
        raise PaymosConfigurationError(
            "currency must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    formatted_amount = format_amount_for_currency(amount, clean_currency)

    if (
        not isinstance(external_order_id, str)
        or "\x00" in external_order_id
        or contains_control_char(external_order_id)
        or contains_lone_surrogate(external_order_id)
        or not external_order_id.strip()
        or utf16_len(external_order_id.strip()) > 128
    ):
        raise PaymosConfigurationError(
            "external_order_id must be 1..128 UTF-16 code units without control characters."
        )
    clean_order_id = external_order_id.strip()
    if clean_order_id.lower().startswith("wgt_"):
        raise PaymosConfigurationError(
            "external_order_id must not start with the reserved 'wgt_' prefix."
        )

    body: dict[str, Any] = {
        "project_id": clean_project,
        "amount": formatted_amount,
        "currency": clean_currency,
        "external_order_id": clean_order_id,
    }

    if network is not None and network != "":
        clean_network = _require_non_empty_str(network, "network").upper()
        if not is_crypto_currency(clean_currency):
            raise PaymosConfigurationError(
                "network must be omitted for fiat-priced invoices; it is only valid for crypto currencies."
            )
        if not is_deposit_network(clean_network):
            raise PaymosConfigurationError(
                "network must be one of the 13 supported Paymos deposit networks."
            )
        body["network"] = clean_network

    if customer_fee_percent is not None:
        if (
            isinstance(customer_fee_percent, bool)
            or not isinstance(customer_fee_percent, int)
            or not (0 <= customer_fee_percent <= 100)
        ):
            raise PaymosConfigurationError(
                "customer_fee_percent must be an integer between 0 and 100."
            )
        body["customer_fee_percent"] = customer_fee_percent

    if client_id is not None and client_id != "":
        if (
            not isinstance(client_id, str)
            or "\x00" in client_id
            or contains_control_char(client_id)
            or contains_lone_surrogate(client_id)
        ):
            raise PaymosConfigurationError("client_id must be a valid UTF-8 string without controls.")
        clean_client_id = client_id.strip()
        if clean_client_id:
            if utf16_len(clean_client_id) > _MAX_CLIENT_ID_UTF16:
                raise PaymosConfigurationError(
                    f"client_id must be at most {_MAX_CLIENT_ID_UTF16} UTF-16 code units."
                )
            body["client_id"] = clean_client_id

    if products is not None:
        if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
            raise PaymosConfigurationError("products must be a sequence of product mappings.")
        if not (1 <= len(products) <= 50):
            raise PaymosConfigurationError("products must contain between 1 and 50 items.")
        body["products"] = [_normalize_invoice_product(item) for item in products]

    if not set(body.keys()).issubset(INVOICE_CREATE_ALLOWED_FIELDS):
        raise PaymosConfigurationError("Invoice payload exceeded strict 8-field allowlist.")
    return body


def build_payment_channel_payload(
    *,
    project_id: str,
    external_id: str,
    **extra: Any,
) -> dict[str, str]:
    """Build strict ``POST /v1/payment-channels`` payload (ONLY ``project_id`` + ``external_id``; NO ``network``)."""
    if extra:
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise PaymosConfigurationError(
            f"POST /v1/payment-channels accepts ONLY project_id and external_id (unexpected: {bad})."
        )
    clean_project = _require_non_empty_str(project_id, "project_id")
    clean_external = _require_non_empty_str(external_id, "external_id")
    if utf16_len(clean_external) > 128:
        raise PaymosConfigurationError("external_id must be 1..128 UTF-16 code units.")
    body = {
        "project_id": clean_project,
        "external_id": clean_external,
    }
    if set(body.keys()) != PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS:
        raise PaymosConfigurationError("Payment channel payload failed strict 2-field allowlist.")
    return body


def build_withdrawal_payload(
    *,
    destination_address: str,
    network: str,
    currency: str,
    amount: Decimal | str | int,
    external_order_id: str,
    **extra: Any,
) -> dict[str, str]:
    """Build strict ``POST /v1/withdrawals`` payload (full token decimals, rejects ``NEAR``/``SUI``)."""
    if extra:
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise PaymosConfigurationError(
            f"POST /v1/withdrawals received unexpected field(s): {bad}."
        )
    clean_dest = _require_non_empty_str(destination_address, "destination_address")
    if contains_anchored_secret_prefix(clean_dest):
        raise PaymosConfigurationError("destination_address must not contain Paymos credentials.")

    clean_network = _require_non_empty_str(network, "network").upper()
    if clean_network in _DEPOSIT_ONLY_SET:
        raise PaymosConfigurationError(
            f"Network {clean_network} is deposit-only and does not support withdrawals."
        )
    if not is_withdrawal_network(clean_network):
        raise PaymosConfigurationError(
            "network must be one of the 11 supported Paymos withdrawal networks."
        )

    clean_currency = _require_non_empty_str(currency, "currency").upper()
    if not is_crypto_currency(clean_currency):
        raise PaymosConfigurationError(
            "Withdrawal currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) "
            "or gold-backed XAUT."
        )

    formatted_amount = _format_withdrawal_amount(amount)

    clean_order_id = _require_non_empty_str(external_order_id, "external_order_id")
    if utf16_len(clean_order_id) > _MAX_WITHDRAWAL_ORDER_ID_UTF16:
        raise PaymosConfigurationError(
            f"external_order_id must be 1..{_MAX_WITHDRAWAL_ORDER_ID_UTF16} UTF-16 code units."
        )

    return {
        "destination_address": clean_dest,
        "network": clean_network,
        "currency": clean_currency,
        "amount": formatted_amount,
        "external_order_id": clean_order_id,
    }


def build_refund_payload(
    *,
    invoice_id: str,
    external_order_id: str,
    mode: str = "full",
    **extra: Any,
) -> dict[str, str]:
    """Build strict ``POST /v1/refunds`` payload (server-calculated; rejects amount/address/network)."""
    if extra:
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise PaymosConfigurationError(
            f"POST /v1/refunds is server-calculated and rejects unexpected field(s): {bad}."
        )
    try:
        clean_invoice_id = validate_prefixed_invoice_id(invoice_id)
    except ValueError as exc:
        raise PaymosConfigurationError(str(exc)) from exc

    if not isinstance(mode, str) or mode not in _REFUND_MODE_SET:
        raise PaymosConfigurationError("mode must be 'full' or 'overpayment'.")

    if (
        not isinstance(external_order_id, str)
        or "\x00" in external_order_id
        or contains_control_char(external_order_id)
        or contains_lone_surrogate(external_order_id)
        or not external_order_id.strip()
        or utf16_len(external_order_id.strip()) > _MAX_REFUND_ORDER_ID_UTF16
    ):
        raise PaymosConfigurationError(
            f"external_order_id is required and must be 1..{_MAX_REFUND_ORDER_ID_UTF16} UTF-16 code units."
        )

    body = {
        "invoice_id": clean_invoice_id,
        "mode": mode,
        "external_order_id": external_order_id.strip(),
    }
    if set(body.keys()) != _REFUND_ALLOWED_FIELDS:
        raise PaymosConfigurationError("Refund payload failed strict 3-field allowlist.")
    return body


def validate_balances_response(data: Any) -> list[dict[str, str]]:
    """Strictly validate ``GET /v1/balances`` top-level JSON array ``[{currency, available}]``.

    Rejects wrapper objects (e.g. ``{"balances": [...]}``), ``[null]``, non-list
    payloads, malformed items, non-string currencies, and invalid decimal amounts.
    """
    if not isinstance(data, list):
        raise PaymosError(
            "Paymos GET /v1/balances response must be a top-level JSON array of {currency, available} objects."
        )
    validated: list[dict[str, str]] = []
    for item in data:
        if not isinstance(item, dict):
            raise PaymosError("Each entry in GET /v1/balances must be a JSON object.")
        raw_currency = item.get("currency")
        raw_available = item.get("available")
        if (
            not isinstance(raw_currency, str)
            or not _CURRENCY_CODE_RE.fullmatch(raw_currency)
            or contains_anchored_secret_prefix(raw_currency)
        ):
            raise PaymosError("Malformed balance item: currency must be an uppercase ASCII asset code.")
        if not is_valid_non_negative_decimal_amount(raw_available):
            raise PaymosError(
                "Malformed balance item: available must be a non-negative decimal string."
            )
        validated.append({"currency": raw_currency, "available": raw_available})
    return validated


def _is_idempotent_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


def _is_retryable_429_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS", "POST"}


def _validate_max_pages(max_pages: int) -> int:
    if (
        isinstance(max_pages, bool)
        or not isinstance(max_pages, int)
        or not (1 <= max_pages <= MAX_ALLOWED_PAGES)
    ):
        raise PaymosConfigurationError(
            f"max_pages must be an integer between 1 and {MAX_ALLOWED_PAGES}."
        )
    return max_pages


class PaymosAiohttpClient:
    """Async ``aiohttp`` client for the Paymos Merchant API v1 (``https://api.paymos.io``)."""

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        project_id: str | None = None,
        base_url: str = API_BASE_URL,
        allow_insecure_loopback: bool = False,
        session: aiohttp.ClientSession | None = None,
        auto_decompress: bool = True,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        clock: Callable[[], float] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        try:
            self.key_metadata = validate_credential_pair(api_key, api_secret)
            self.base_url = validate_api_base_url(
                base_url,
                allow_insecure_loopback=allow_insecure_loopback,
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=(api_secret,)) from exc

        if not isinstance(auto_decompress, bool):
            raise PaymosConfigurationError("auto_decompress must be a bool.")
        if session is not None:
            _validate_injected_session(session)

        self._api_key = api_key
        self._api_secret = api_secret
        self._session: aiohttp.ClientSession | None = session
        self._owns_session: bool = session is None
        self.auto_decompress: bool = auto_decompress

        if project_id is None:
            self.project_id: str | None = None
        else:
            self.project_id = _require_non_empty_str(project_id, "project_id")

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes < 64
        ):
            raise PaymosConfigurationError("max_response_bytes must be an integer >= 64.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = max_response_bytes
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._monotonic: Callable[[], float] = monotonic if monotonic is not None else time.monotonic
        self._sleep: Callable[[float], Awaitable[None]] = (
            sleep if sleep is not None else asyncio.sleep
        )
        self._base_origin = urlsplit(self.base_url)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(base_url={self.base_url!r}, "
            f"key={self.key_metadata.masked_key!r}, "
            f"role={self.key_metadata.role.value!r}, "
            f"env={self.key_metadata.environment.value!r})"
        )

    @property
    def api_key(self) -> str:
        return self._api_key

    @property
    def _secrets(self) -> tuple[str, str]:
        return (self._api_key, self._api_secret)

    def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = _create_managed_session(auto_decompress=self.auto_decompress)
            self._owns_session = True
        elif self._session.closed:
            if self._owns_session:
                self._session = _create_managed_session(auto_decompress=self.auto_decompress)
            else:
                raise PaymosError("Injected aiohttp.ClientSession is closed.")
        if not self._owns_session:
            _validate_injected_session(self._session)
        return self._session

    async def __aenter__(self) -> PaymosAiohttpClient:
        self._ensure_session()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def close(self) -> None:
        """Close the internally managed ``aiohttp.ClientSession`` (never closes caller-injected sessions)."""
        if self._owns_session and self._session is not None:
            session = self._session
            self._session = None
            if not session.closed:
                await session.close()

    async def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        max_retries: int | None = None,
    ) -> Any:
        """Execute a Paymos Merchant API request (unsigned for ``GET /v1/time``, HMAC-SHA256 signed otherwise)."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        try:
            clean_path = validate_api_path(path)
            query_str = canonicalize_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._secrets) from exc

        unsigned = False
        try:
            if is_unsigned_route(clean_path):
                if upper_method != "GET":
                    raise PaymosConfigurationError("GET /v1/time only supports HTTP GET.")
                unsigned = True
            else:
                validate_key_for_route(self.key_metadata, clean_path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._secrets) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosConfigurationError(
                    "Request payload could not be serialized to strict JSON.",
                    secrets=self._secrets,
                ) from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_target = urlsplit(url)
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError("Constructed request URL does not match configured origin.")

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")

        session = self._ensure_session()
        overall_deadline = self._monotonic() + self.timeout_seconds

        for attempt in range(retries + 1):
            remaining = overall_deadline - self._monotonic()
            if remaining <= 0.0:
                raise PaymosTimeoutError("Paymos API request exceeded overall wall-clock deadline.")

            headers: dict[str, str] = {
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
            if not unsigned:
                timestamp = int(self._clock())
                try:
                    signed = sign_request(
                        api_key=self._api_key,
                        api_secret=self._api_secret,
                        timestamp=timestamp,
                        method=upper_method,
                        path=clean_path,
                        query=query_str,
                        body=body_bytes if body_bytes is not None else b"",
                    )
                except (TypeError, ValueError) as exc:
                    raise PaymosConfigurationError(str(exc), secrets=self._secrets) from exc
                headers.update(signed.headers)

            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            try:
                response = await _execute_aiohttp_request(
                    session,
                    upper_method,
                    url,
                    headers,
                    body_bytes,
                    scheme=self._base_origin.scheme,
                    overall_deadline=overall_deadline,
                    max_response_bytes=self.max_response_bytes,
                    auto_decompress=self.auto_decompress,
                    monotonic=self._monotonic,
                )
            except (PaymosRedirectError, PaymosResponseTooLargeError, PaymosConfigurationError):
                raise
            except (PaymosTimeoutError, aiohttp.ClientError, OSError) as exc:
                if attempt < retries and _is_idempotent_method(upper_method):
                    rem_after = overall_deadline - self._monotonic()
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if rem_after > 0.0 and delay < rem_after:
                        if delay > 0:
                            await self._sleep(delay)
                        continue
                if isinstance(exc, PaymosTimeoutError):
                    raise
                raise PaymosError(
                    f"Paymos API transport failure: {type(exc).__name__}",
                    secrets=self._secrets,
                ) from exc

            if 300 <= response.status <= 399:
                raise PaymosRedirectError(response.status)

            should_retry = (
                response.status == 429 and _is_retryable_429_method(upper_method)
            ) or (500 <= response.status <= 599 and _is_idempotent_method(upper_method))

            if attempt < retries and should_retry:
                rem_after = overall_deadline - self._monotonic()
                retry_after = _parse_retry_after_seconds(response.headers)
                backoff = self.base_delay_seconds * (2**attempt)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if rem_after > 0.0 and delay < rem_after:
                    if delay > 0:
                        await self._sleep(delay)
                    continue

            if not (200 <= response.status < 300):
                raise PaymosApiError(
                    response.status,
                    response.body,
                    response.headers,
                    secrets=self._secrets,
                )

            if not response.body or not response.body.strip():
                return {}

            try:
                return json.loads(response.body, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise PaymosError("Paymos API returned invalid JSON.") from exc

        raise AssertionError("unreachable")  # pragma: no cover

    @classmethod
    async def fetch_server_time(
        cls,
        *,
        base_url: str = API_BASE_URL,
        allow_insecure_loopback: bool = False,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 16 * 1024,
        session: aiohttp.ClientSession | None = None,
        auto_decompress: bool = True,
        monotonic: Callable[[], float] | None = None,
    ) -> int:
        """Call unsigned ``GET /v1/time`` without any API credentials and return validated ``server_time``."""
        try:
            clean_base = validate_api_base_url(
                base_url,
                allow_insecure_loopback=allow_insecure_loopback,
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if not isinstance(auto_decompress, bool):
            raise PaymosConfigurationError("auto_decompress must be a bool.")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes < 64
        ):
            raise PaymosConfigurationError("max_response_bytes must be an integer >= 64.")

        owns_session = session is None
        if session is not None:
            _validate_injected_session(session)
            active_session = session
        else:
            active_session = _create_managed_session(auto_decompress=auto_decompress)

        mono = monotonic if monotonic is not None else time.monotonic
        overall_deadline = mono() + float(timeout_seconds)
        parsed = urlsplit(clean_base)
        url = f"{clean_base}/v1/time"
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        try:
            try:
                response = await _execute_aiohttp_request(
                    active_session,
                    "GET",
                    url,
                    headers,
                    None,
                    scheme=parsed.scheme,
                    overall_deadline=overall_deadline,
                    max_response_bytes=int(max_response_bytes),
                    auto_decompress=auto_decompress,
                    monotonic=mono,
                )
            except (
                PaymosTimeoutError,
                PaymosRedirectError,
                PaymosResponseTooLargeError,
                PaymosConfigurationError,
            ):
                raise
            except (aiohttp.ClientError, OSError) as exc:
                raise PaymosError(f"Paymos API transport failure: {type(exc).__name__}") from exc
        finally:
            if owns_session and not active_session.closed:
                await active_session.close()

        if 300 <= response.status <= 399:
            raise PaymosRedirectError(response.status)
        if response.status != 200:
            raise PaymosApiError(response.status, response.body, response.headers)
        try:
            data = json.loads(response.body, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise PaymosError("Paymos /v1/time returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise PaymosError("Paymos /v1/time response must be a JSON object.")
        server_time = data.get("server_time")
        if (
            isinstance(server_time, bool)
            or not isinstance(server_time, int)
            or not (MIN_SERVER_TIME_SECONDS <= server_time <= MAX_SERVER_TIME_SECONDS)
        ):
            raise PaymosError("Paymos /v1/time returned an invalid or out-of-bounds server_time.")
        return server_time

    async def get_time(self) -> dict[str, Any]:
        """Fetch Paymos server Unix time via unsigned ``GET /v1/time``."""
        result = await self.request("GET", "/v1/time")
        if not isinstance(result, dict):
            raise PaymosError("Paymos /v1/time response must be a JSON object.")
        server_time = result.get("server_time")
        if (
            isinstance(server_time, bool)
            or not isinstance(server_time, int)
            or not (MIN_SERVER_TIME_SECONDS <= server_time <= MAX_SERVER_TIME_SECONDS)
        ):
            raise PaymosError("Paymos /v1/time returned an invalid or out-of-bounds server_time.")
        return result

    async def get_balances(self) -> list[dict[str, str]]:
        """Fetch merchant balances via ``GET /v1/balances`` (strict top-level array; requires ``rk_*``)."""
        result = await self.request("GET", "/v1/balances")
        return validate_balances_response(result)

    async def _paginate(
        self,
        fetch_page: Callable[[str | None], Awaitable[dict[str, Any]]],
        *,
        initial_cursor: str | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
        stop_on_empty_items: bool = False,
    ) -> AsyncIterator[dict[str, Any]]:
        limit_pages = _validate_max_pages(max_pages)
        cursor = initial_cursor
        seen_cursors: set[str] = set()
        if isinstance(cursor, str) and cursor:
            seen_cursors.add(cursor)

        for _ in range(limit_pages):
            page = await fetch_page(cursor)
            if not isinstance(page, dict):
                raise PaymosError("Paginated Paymos API response must be a JSON object.")
            items = page.get("items")
            if not isinstance(items, list):
                raise PaymosError("Paginated Paymos API response must contain an 'items' list.")
            for item in items:
                if not isinstance(item, dict):
                    raise PaymosError(
                        "Each item in paginated Paymos API response must be a JSON object."
                    )
                yield item

            if stop_on_empty_items and not items:
                return

            next_cursor = page.get("next_cursor")
            if next_cursor is None or next_cursor == "":
                return
            if not isinstance(next_cursor, str):
                raise PaymosError("Paginated Paymos API 'next_cursor' must be a string or null.")
            if next_cursor in seen_cursors:
                raise PaymosError("Paymos API returned the same pagination cursor twice.")
            seen_cursors.add(next_cursor)
            cursor = next_cursor

    async def create_invoice(
        self,
        *,
        amount: Decimal | str | int,
        currency: str,
        external_order_id: str,
        project_id: str | None = None,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[Mapping[str, Any]] | None = None,
        validate_checkout_url: bool = True,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create an invoice via ``POST /v1/invoices`` using the strict 8-field allowlist."""
        resolved_project = project_id if project_id is not None else self.project_id
        if resolved_project is None:
            raise PaymosConfigurationError("project_id is required to create an invoice.")
        body = build_invoice_payload(
            project_id=resolved_project,
            amount=amount,
            currency=currency,
            external_order_id=external_order_id,
            network=network,
            customer_fee_percent=customer_fee_percent,
            client_id=client_id,
            products=products,
            **extra,
        )
        result = await self.request("POST", "/v1/invoices", payload=body)
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/invoices response must be a JSON object.")
        if validate_checkout_url:
            payment_url = result.get("payment_url")
            if not isinstance(payment_url, str):
                raise PaymosError("Paymos POST /v1/invoices response is missing payment_url.")
            try:
                validate_hosted_checkout_url(payment_url)
            except ValueError as exc:
                raise PaymosError(
                    "Paymos POST /v1/invoices returned a payment_url outside the Hosted Checkout allowlist."
                ) from exc
        return result

    async def get_invoice(
        self,
        invoice_id: str,
        *,
        validate_checkout_url: bool = True,
    ) -> dict[str, Any]:
        """Fetch an invoice via ``GET /v1/invoices/{id}`` (enforces ``inv_*`` prefix & validates ``payment_url``)."""
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = await self.request("GET", f"/v1/invoices/{encode_path_segment(clean_id)}")
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/invoices/{id} response must be a JSON object.")
        if validate_checkout_url and "payment_url" in result and result["payment_url"] is not None:
            try:
                validate_hosted_checkout_url(result["payment_url"])
            except ValueError as exc:
                raise PaymosError(
                    "Paymos GET /v1/invoices/{id} returned a payment_url outside the Hosted Checkout allowlist."
                ) from exc
        return result

    async def list_invoices(
        self,
        *,
        project_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices``."""
        filters: dict[str, Any] = {}
        clean_project = _optional_str_filter(project_id, "project_id")
        if clean_project is not None:
            filters["project_id"] = clean_project
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
                raise PaymosConfigurationError("limit must be an integer between 1 and 100.")
            filters["limit"] = limit
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if status is not None:
            if isinstance(status, str):
                clean_status = _require_non_empty_str(status, "status")
                if clean_status not in _INVOICE_STATUS_SET:
                    raise PaymosConfigurationError(
                        f"Invalid invoice status filter: {clean_status!r}."
                    )
                filters["status"] = clean_status
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                if not status:
                    raise PaymosConfigurationError("status sequence cannot be empty.")
                cleaned_statuses: list[str] = []
                for item in status:
                    cs = _require_non_empty_str(item, "status")
                    if cs not in _INVOICE_STATUS_SET:
                        raise PaymosConfigurationError(f"Invalid invoice status filter: {cs!r}.")
                    cleaned_statuses.append(cs)
                filters["status"] = cleaned_statuses
            else:
                raise PaymosConfigurationError("status must be a string or sequence of strings.")
        clean_order = _optional_str_filter(external_order_id, "external_order_id")
        if clean_order is not None:
            filters["external_order_id"] = clean_order
        if created_from is not None:
            if isinstance(created_from, bool) or not isinstance(created_from, int) or created_from < 0:
                raise PaymosConfigurationError("created_from must be a non-negative integer.")
            filters["created_from"] = created_from
        if created_to is not None:
            if isinstance(created_to, bool) or not isinstance(created_to, int) or created_to < 0:
                raise PaymosConfigurationError("created_to must be a non-negative integer.")
            filters["created_to"] = created_to
        result = await self.request("GET", "/v1/invoices", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/invoices response must be a JSON object.")
        return result

    async def iter_invoices(
        self,
        *,
        project_id: str | None = None,
        limit: int | None = 100,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> AsyncIterator[dict[str, Any]]:
        """Asynchronously iterate across bounded pages of ``GET /v1/invoices`` rejecting repeated cursors."""
        async for item in self._paginate(
            lambda cur: self.list_invoices(
                project_id=project_id,
                limit=limit,
                cursor=cur,
                status=status,
                external_order_id=external_order_id,
                created_from=created_from,
                created_to=created_to,
            ),
            initial_cursor=cursor,
            max_pages=max_pages,
        ):
            yield item

    async def cancel_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """Cancel an invoice via ``POST /v1/invoices/{id}/cancel`` with required ``{"reason": ...}`` (1..500)."""
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if (
            not isinstance(reason, str)
            or "\x00" in reason
            or contains_lone_surrogate(reason)
            or not reason.strip()
            or utf16_len(reason.strip()) > _MAX_CANCEL_REASON_UTF16
        ):
            raise PaymosConfigurationError(
                f"reason is required and must be 1..{_MAX_CANCEL_REASON_UTF16} UTF-16 code units."
            )
        result = await self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/cancel",
            payload={"reason": reason.strip()},
        )
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/invoices/{id}/cancel response must be a JSON object.")
        return result

    async def confirm_payment(self, invoice_id: str, currency: str, network: str) -> dict[str, Any]:
        """Lock currency and network on an invoice via ``POST /v1/invoices/{id}/confirm-payment``."""
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        clean_currency = _require_non_empty_str(currency, "currency").upper()
        if not is_crypto_currency(clean_currency):
            raise PaymosConfigurationError(
                "currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
            )
        clean_network = _require_non_empty_str(network, "network").upper()
        if not is_deposit_network(clean_network):
            raise PaymosConfigurationError(
                "network must be one of the 13 supported Paymos deposit networks."
            )
        result = await self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/confirm-payment",
            payload={"currency": clean_currency, "network": clean_network},
        )
        if not isinstance(result, dict):
            raise PaymosError(
                "Paymos POST /v1/invoices/{id}/confirm-payment response must be a JSON object."
            )
        return result

    async def create_payment_channel(
        self,
        project_id: str | None = None,
        external_id: str | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create or fetch a Payment Channel via ``POST /v1/payment-channels`` (ONLY ``project_id`` + ``external_id``)."""
        resolved_project = project_id if project_id is not None else self.project_id
        if resolved_project is None:
            raise PaymosConfigurationError("project_id is required to create a payment channel.")
        if external_id is None:
            raise PaymosConfigurationError("external_id is required to create a payment channel.")
        body = build_payment_channel_payload(
            project_id=resolved_project,
            external_id=external_id,
            **extra,
        )
        result = await self.request("POST", "/v1/payment-channels", payload=body)
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/payment-channels response must be a JSON object.")
        return result

    async def get_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """Fetch a Payment Channel via ``GET /v1/payment-channels/{id}``."""
        try:
            clean_id = validate_invoice_id(channel_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = await self.request("GET", f"/v1/payment-channels/{encode_path_segment(clean_id)}")
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/payment-channels/{id} response must be a JSON object.")
        return result

    async def list_payment_channels(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List Payment Channels via ``GET /v1/payment-channels``."""
        filters: dict[str, Any] = {}
        clean_project = _optional_str_filter(project_id, "project_id")
        if clean_project is not None:
            filters["project_id"] = clean_project
        if status is not None:
            if isinstance(status, str):
                cs = _require_non_empty_str(status, "status")
                if cs not in _PAYMENT_CHANNEL_STATUS_SET:
                    raise PaymosConfigurationError(
                        f"Invalid payment channel status filter: {cs!r}."
                    )
                filters["status"] = cs
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                if not status:
                    raise PaymosConfigurationError("status sequence cannot be empty.")
                cleaned: list[str] = []
                for item in status:
                    cs = _require_non_empty_str(item, "status")
                    if cs not in _PAYMENT_CHANNEL_STATUS_SET:
                        raise PaymosConfigurationError(
                            f"Invalid payment channel status filter: {cs!r}."
                        )
                    cleaned.append(cs)
                filters["status"] = cleaned
            else:
                raise PaymosConfigurationError("status must be a string or sequence of strings.")
        clean_ext = _optional_str_filter(external_id, "external_id")
        if clean_ext is not None:
            filters["external_id"] = clean_ext
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
                raise PaymosConfigurationError("limit must be an integer between 1 and 100.")
            filters["limit"] = limit
        result = await self.request("GET", "/v1/payment-channels", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/payment-channels response must be a JSON object.")
        return result

    async def iter_payment_channels(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = 100,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> AsyncIterator[dict[str, Any]]:
        """Asynchronously iterate across bounded pages of ``GET /v1/payment-channels``."""
        async for item in self._paginate(
            lambda cur: self.list_payment_channels(
                project_id=project_id,
                status=status,
                external_id=external_id,
                cursor=cur,
                limit=limit,
            ),
            initial_cursor=cursor,
            max_pages=max_pages,
        ):
            yield item

    async def block_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """Block a Payment Channel via ``POST /v1/payment-channels/{id}/block``."""
        try:
            clean_id = validate_invoice_id(channel_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = await self.request(
            "POST", f"/v1/payment-channels/{encode_path_segment(clean_id)}/block"
        )
        if not isinstance(result, dict):
            raise PaymosError(
                "Paymos POST /v1/payment-channels/{id}/block response must be a JSON object."
            )
        return result

    async def unblock_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """Unblock a Payment Channel via ``POST /v1/payment-channels/{id}/unblock``."""
        try:
            clean_id = validate_invoice_id(channel_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = await self.request(
            "POST", f"/v1/payment-channels/{encode_path_segment(clean_id)}/unblock"
        )
        if not isinstance(result, dict):
            raise PaymosError(
                "Paymos POST /v1/payment-channels/{id}/unblock response must be a JSON object."
            )
        return result

    async def get_payment_channel_deposit(self, deposit_id: str) -> dict[str, Any]:
        """Fetch a Payment Channel deposit via ``GET /v1/payment-channel-deposits/{id}``."""
        try:
            clean_id = validate_invoice_id(deposit_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = await self.request(
            "GET", f"/v1/payment-channel-deposits/{encode_path_segment(clean_id)}"
        )
        if not isinstance(result, dict):
            raise PaymosError(
                "Paymos GET /v1/payment-channel-deposits/{id} response must be a JSON object."
            )
        return result

    async def list_payment_channel_deposits(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
    ) -> dict[str, Any]:
        """Read one page of the confirmed Payment Channel deposit feed via ``GET /v1/payment-channel-deposits``."""
        filters: dict[str, Any] = {}
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
                raise PaymosConfigurationError("limit must be an integer between 1 and 100.")
            filters["limit"] = limit
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        clean_project = _optional_str_filter(project_id, "project_id")
        if clean_project is not None:
            filters["project_id"] = clean_project
        clean_channel = _optional_str_filter(payment_channel_id, "payment_channel_id")
        if clean_channel is not None:
            filters["payment_channel_id"] = clean_channel
        if confirmed_from is not None:
            if (
                isinstance(confirmed_from, bool)
                or not isinstance(confirmed_from, int)
                or confirmed_from < 0
            ):
                raise PaymosConfigurationError("confirmed_from must be a non-negative integer.")
            filters["confirmed_from"] = confirmed_from
        result = await self.request("GET", "/v1/payment-channel-deposits", query=filters)
        if not isinstance(result, dict):
            raise PaymosError(
                "Paymos GET /v1/payment-channel-deposits response must be a JSON object."
            )
        return result

    async def iter_payment_channel_deposits(
        self,
        *,
        limit: int | None = 100,
        cursor: str | None = None,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> AsyncIterator[dict[str, Any]]:
        """Asynchronously iterate across bounded pages of ``GET /v1/payment-channel-deposits``."""
        async for item in self._paginate(
            lambda cur: self.list_payment_channel_deposits(
                limit=limit,
                cursor=cur,
                project_id=project_id,
                payment_channel_id=payment_channel_id,
                confirmed_from=confirmed_from,
            ),
            initial_cursor=cursor,
            max_pages=max_pages,
        ):
            yield item

    async def create_withdrawal(
        self,
        *,
        destination_address: str,
        network: str,
        currency: str,
        amount: Decimal | str | int,
        external_order_id: str,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create a withdrawal via ``POST /v1/withdrawals`` (requires ``rk_*``; rejects ``NEAR``/``SUI``)."""
        body = build_withdrawal_payload(
            destination_address=destination_address,
            network=network,
            currency=currency,
            amount=amount,
            external_order_id=external_order_id,
            **extra,
        )
        result = await self.request("POST", "/v1/withdrawals", payload=body)
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/withdrawals response must be a JSON object.")
        return result

    async def get_withdrawal(self, withdrawal_id: str) -> dict[str, Any]:
        """Fetch a withdrawal via ``GET /v1/withdrawals/{id}`` (requires ``rk_*``)."""
        try:
            clean_id = validate_invoice_id(withdrawal_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = await self.request("GET", f"/v1/withdrawals/{encode_path_segment(clean_id)}")
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/withdrawals/{id} response must be a JSON object.")
        return result

    async def list_withdrawals(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List withdrawals via ``GET /v1/withdrawals`` (requires ``rk_*``)."""
        filters: dict[str, Any] = {}
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
                raise PaymosConfigurationError("limit must be an integer between 1 and 100.")
            filters["limit"] = limit
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if status is not None:
            if isinstance(status, str):
                cs = _require_non_empty_str(status, "status")
                if cs not in _WITHDRAWAL_STATUS_SET:
                    raise PaymosConfigurationError(f"Invalid withdrawal status filter: {cs!r}.")
                filters["status"] = cs
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                if not status:
                    raise PaymosConfigurationError("status sequence cannot be empty.")
                cleaned: list[str] = []
                for item in status:
                    cs = _require_non_empty_str(item, "status")
                    if cs not in _WITHDRAWAL_STATUS_SET:
                        raise PaymosConfigurationError(f"Invalid withdrawal status filter: {cs!r}.")
                    cleaned.append(cs)
                filters["status"] = cleaned
            else:
                raise PaymosConfigurationError("status must be a string or sequence of strings.")
        clean_order = _optional_str_filter(external_order_id, "external_order_id")
        if clean_order is not None:
            filters["external_order_id"] = clean_order
        if created_from is not None:
            if isinstance(created_from, bool) or not isinstance(created_from, int) or created_from < 0:
                raise PaymosConfigurationError("created_from must be a non-negative integer.")
            filters["created_from"] = created_from
        if created_to is not None:
            if isinstance(created_to, bool) or not isinstance(created_to, int) or created_to < 0:
                raise PaymosConfigurationError("created_to must be a non-negative integer.")
            filters["created_to"] = created_to
        result = await self.request("GET", "/v1/withdrawals", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/withdrawals response must be a JSON object.")
        return result

    async def iter_withdrawals(
        self,
        *,
        limit: int | None = 100,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> AsyncIterator[dict[str, Any]]:
        """Asynchronously iterate across bounded pages of ``GET /v1/withdrawals``."""
        async for item in self._paginate(
            lambda cur: self.list_withdrawals(
                limit=limit,
                cursor=cur,
                status=status,
                external_order_id=external_order_id,
                created_from=created_from,
                created_to=created_to,
            ),
            initial_cursor=cursor,
            max_pages=max_pages,
        ):
            yield item

    async def cancel_withdrawal(self, withdrawal_id: str, reason: str) -> dict[str, Any]:
        """Cancel a withdrawal via ``POST /v1/withdrawals/{id}/cancel`` with required ``reason``."""
        try:
            clean_id = validate_invoice_id(withdrawal_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        if (
            not isinstance(reason, str)
            or "\x00" in reason
            or contains_lone_surrogate(reason)
            or not reason.strip()
            or utf16_len(reason.strip()) > _MAX_CANCEL_REASON_UTF16
        ):
            raise PaymosConfigurationError(
                f"reason is required and must be 1..{_MAX_CANCEL_REASON_UTF16} UTF-16 code units."
            )
        result = await self.request(
            "POST",
            f"/v1/withdrawals/{encode_path_segment(clean_id)}/cancel",
            payload={"reason": reason.strip()},
        )
        if not isinstance(result, dict):
            raise PaymosError(
                "Paymos POST /v1/withdrawals/{id}/cancel response must be a JSON object."
            )
        return result

    async def create_refund(
        self,
        *,
        invoice_id: str,
        external_order_id: str,
        mode: str = "full",
        **extra: Any,
    ) -> dict[str, Any]:
        """Create a server-calculated refund via ``POST /v1/refunds`` requiring an ``inv_*`` invoice ID."""
        body = build_refund_payload(
            invoice_id=invoice_id,
            external_order_id=external_order_id,
            mode=mode,
            **extra,
        )
        result = await self.request("POST", "/v1/refunds", payload=body)
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/refunds response must be a JSON object.")
        return result

    async def get_refund(self, refund_id: str) -> dict[str, Any]:
        """Fetch a refund by withdrawal ID via ``GET /v1/refunds/{id}``."""
        try:
            clean_id = validate_invoice_id(refund_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = await self.request("GET", f"/v1/refunds/{encode_path_segment(clean_id)}")
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/refunds/{id} response must be a JSON object.")
        return result

    async def list_refunds(
        self,
        *,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List refunds via ``GET /v1/refunds``."""
        filters: dict[str, Any] = {}
        clean_invoice_id = _optional_str_filter(invoice_id, "invoice_id")
        if clean_invoice_id is not None:
            filters["invoice_id"] = clean_invoice_id
        if status is not None:
            if isinstance(status, str):
                cs = _require_non_empty_str(status, "status")
                if cs not in _WITHDRAWAL_STATUS_SET:
                    raise PaymosConfigurationError(f"Invalid refund status filter: {cs!r}.")
                filters["status"] = cs
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                if not status:
                    raise PaymosConfigurationError("status sequence cannot be empty.")
                cleaned: list[str] = []
                for item in status:
                    cs = _require_non_empty_str(item, "status")
                    if cs not in _WITHDRAWAL_STATUS_SET:
                        raise PaymosConfigurationError(f"Invalid refund status filter: {cs!r}.")
                    cleaned.append(cs)
                filters["status"] = cleaned
            else:
                raise PaymosConfigurationError("status must be a string or sequence of strings.")
        clean_from = _optional_str_filter(created_from, "created_from")
        if clean_from is not None:
            filters["created_from"] = clean_from
        clean_to = _optional_str_filter(created_to, "created_to")
        if clean_to is not None:
            filters["created_to"] = clean_to
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
                raise PaymosConfigurationError("limit must be an integer between 1 and 100.")
            filters["limit"] = limit
        result = await self.request("GET", "/v1/refunds", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/refunds response must be a JSON object.")
        return result

    async def iter_refunds(
        self,
        *,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        cursor: str | None = None,
        limit: int | None = 100,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> AsyncIterator[dict[str, Any]]:
        """Asynchronously iterate across bounded pages of ``GET /v1/refunds``."""
        async for item in self._paginate(
            lambda cur: self.list_refunds(
                invoice_id=invoice_id,
                status=status,
                created_from=created_from,
                created_to=created_to,
                cursor=cur,
                limit=limit,
            ),
            initial_cursor=cursor,
            max_pages=max_pages,
        ):
            yield item
