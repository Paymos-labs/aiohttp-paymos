# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Package version (`aiohttp_paymos.__version__`) and Python / `aiohttp` versions
- Minimal reproduction steps (with all API keys, secrets, and webhook secrets redacted)
- Expected vs. observed behavior

We acknowledge reports promptly and coordinate fixes before public disclosure.

## Built-in Security Controls

- **Single locked API origin:** Production and Sandbox requests are strictly locked to `https://api.paymos.io` with TLS 1.2+ and hostname verification enabled. Loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`) requires an explicit `allow_insecure_loopback=True` opt-in for local automated tests only.
- **No HTTP redirects:** `allow_redirects=False` is enforced on every request and `3xx` responses fail closed immediately so signed `Authorization` headers never leave `https://api.paymos.io`.
- **Bounded async streaming & deadlines:** Monotonic wall-clock deadlines cover connection, headers, chunked response reads, and retry/backoff waits; API responses and inbound webhooks enforce a strict `1 MiB` streaming body cap before full buffering.
- **Strict route-vs-role/environment signing:** Payment (`pk_*`) and Payout (`rk_*`) keys, Live (`*_live_*`) vs. Sandbox (`*_test_*`) environments, and unsigned `GET /v1/time` are enforced across raw and multi-pass percent-decoded lowercase paths (up to 6 passes) while rejecting `;` matrix parameters and widget keys (`wgt_*`).
- **Constant-time webhook verification & zero oracles:** `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) is verified in constant time with non-short-circuiting `hmac.compare_digest` across all `(secret, v1)` pairs, supporting dual-secret rotation (`secret` + `previous_secret`), `0..86400s` replay tolerance, duplicate-header rejection via `request.headers.getall`, and uniform RFC 9457 `application/problem+json; charset=utf-8` (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) error responses with zero secret-presence oracles.
- **Fail-closed secret redaction:** Strictly linear-time `O(N)` multi-pass redactor strips Paymos credentials, auth tokens, and `v1=` signatures from error messages and RFC 9457 `ProblemDetails`.
