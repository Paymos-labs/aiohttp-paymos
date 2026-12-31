# Changelog

All notable changes to `aiohttp-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added
- `PaymosAiohttpClient` async client wrapping an injected or managed `aiohttp.ClientSession` locked to `https://api.paymos.io` with TLS 1.2+, `allow_redirects=False`, monotonic wall-clock deadlines, `1 MiB` streaming response cap, RFC 3986 exact-query preservation, and bounded cursor pagination.
- Full Paymos Merchant API v1 operations: `get_time()` / `fetch_server_time()` (unsigned `GET /v1/time`), `create_invoice()`, `get_invoice()`, `list_invoices()`, `iter_invoices()`, `cancel_invoice()`, `confirm_payment()`, `create_payment_channel()`, `get_payment_channel()`, `list_payment_channels()`, `iter_payment_channels()`, `block_payment_channel()`, `unblock_payment_channel()`, `get_payment_channel_deposit()`, `list_payment_channel_deposits()`, `iter_payment_channel_deposits()`, `get_balances()`, `create_withdrawal()`, `get_withdrawal()`, `list_withdrawals()`, `iter_withdrawals()`, `cancel_withdrawal()`, `create_refund()`, `get_refund()`, `list_refunds()`, and `iter_refunds()`.
- Canonical HMAC-SHA256 request signer (`aiohttp_paymos.auth`) enforcing route-vs-role/environment rules across raw and up to 6 percent-decode passes, rejecting `;` matrix parameters and widget keys (`wgt_*`).
- `aiohttp.web` webhook verification middleware (`paymos_webhook_middleware`) and handler helper (`parse_paymos_webhook`) with `1 MiB` streaming body cap before full buffering, constant-time non-short-circuiting verification across all `(secret, v1)` pairs, primary + rotated `whsec_*` secret support, `0..86400s` replay tolerance, duplicate/alias header rejection via `request.headers.getall`, zero secret-presence oracles, and RFC 9457 `application/problem+json; charset=utf-8` error responses.
- Strictly linear `O(N)` fail-closed secret redactor (`aiohttp_paymos.redactor`), strict Hosted Checkout URL & API origin validators and canonical catalogs (`aiohttp_paymos.validation`), and RFC 9457 `ProblemDetails` (`aiohttp_paymos.problem_details`).
- Self-contained 20/20 Paymos SDK conformance vector test suite and live `aiohttp.web` IPv4 + IPv6 `[::1]` loopback integration tests.
