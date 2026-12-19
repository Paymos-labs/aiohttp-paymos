# aiohttp-paymos

Production-grade async [`aiohttp`](https://docs.aiohttp.org/) client and `aiohttp.web` webhook verification middleware for the [Paymos](https://paymos.io) Merchant API v1.

`aiohttp-paymos` depends **only on `aiohttp>=3.9,<4`** and the Python standard library — zero extra runtime dependencies, exact `Decimal` string precision on every monetary amount, strict Paymos HMAC-SHA256 request signing, constant-time `X-Webhook-Signature` verification, and RFC 9457 `ProblemDetails` error handling.

## Key Capabilities

- **Async Merchant API client (`PaymosAiohttpClient`):** Wraps either a managed `aiohttp.ClientSession` (via `async with PaymosAiohttpClient(...) as client:`) or a caller-injected session with TLS 1.2+ hostname verification, `allow_redirects=False` (so signed headers never leave the API origin), monotonic wall-clock deadlines across retries and streaming reads, a `1 MiB` response body cap, RFC 3986 exact-query preservation, and bounded cursor pagination (`iter_invoices`, `iter_withdrawals`, `iter_refunds`, `iter_payment_channels`, `iter_payment_channel_deposits`).
- **Strict wire & route-vs-role enforcement (`aiohttp_paymos.auth`):** Canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp` signing, empty body hashed as `""` (never `sha256("")`), unsigned `GET /v1/time`, strict Payment (`pk_*`) vs. Payout (`rk_*`) and Live (`*_live_*`) vs. Sandbox (`*_test_*`) route checks across raw and up to 6 percent-decoded passes, rejecting widget keys (`wgt_*`) and `;` matrix parameters.
- **`aiohttp.web` webhook middleware & handler helper (`aiohttp_paymos.webhook`):** `paymos_webhook_middleware(...)` and `parse_paymos_webhook(request, ...)` verify `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) in constant time with non-short-circuiting `hmac.compare_digest` across all `(secret, v1)` pairs (primary + rotated previous `whsec_*`), `0..86400s` replay tolerance, `1 MiB` streaming body cap enforced BEFORE full buffering, duplicate/alias signature header rejection via `request.headers.getall`, zero secret-presence oracles, and RFC 9457 `application/problem+json; charset=utf-8` (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) error responses.
- **Canonical catalogs & strict URL validators (`aiohttp_paymos.validation`):** Locked `https://api.paymos.io` origin (explicit `allow_insecure_loopback=True` for local tests on `127.0.0.1`, `localhost`, or `[::1]` only), strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), asset/network/fiat constants, 9 `InvoiceStatus` values, and 18 webhook event types.
- **Fail-closed `O(N)` secret redactor (`aiohttp_paymos.redactor`):** Strictly linear-time multi-pass redactor stripping credentials, auth tokens, and `v1=` signatures from exceptions and RFC 9457 `ProblemDetails`.

## Paymos Platform Summary

- **Model:** Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger).
- **Supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Supported networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Fiat invoicing:** 45 ISO 4217 currencies (`JPY`, `KRW`, `VND`, `CLP` with 0 decimals; `BHD`, `KWD` with 3 decimals; 39 currencies with 2 decimals).
- **Fees:** Standard 1.0% incoming processing fee (high-volume merchants may qualify for a reduced rate of 0.3% on request) and 0% Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

## Installation

```bash
pip install aiohttp-paymos
```

Requires Python 3.10+ and `aiohttp>=3.9,<4`.

## Quick Start

### 1. Async Invoice Creation & Balance Lookup

Paymos uses `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`). Payment keys (`pk_*`) handle invoices, Payment Channels, and refunds; Payout keys (`rk_*`) handle balances and withdrawals.

```python
import asyncio
import os
from aiohttp_paymos import PaymosAiohttpClient


async def main() -> None:
    # Payment key: invoices, payment channels, refunds
    async with PaymosAiohttpClient(
        api_key=os.environ["PAYMOS_PAYMENT_KEY"],       # pk_live_... or pk_test_...
        api_secret=os.environ["PAYMOS_PAYMENT_SECRET"], # sk_live_... or sk_test_...
        project_id=os.environ["PAYMOS_PROJECT_ID"],
    ) as payments:
        server_time = await payments.get_time()  # unsigned GET /v1/time
        print("Server time:", server_time["server_time"])

        invoice = await payments.create_invoice(
            amount="47.00",
            currency="USD",
            external_order_id="order-1001",
            products=[
                {
                    "title": "Pro Plan",
                    "description": "Monthly subscription",
                    "quantity": 1,
                    "unit_amount": "47.00",
                }
            ],
        )
        print("Hosted Checkout URL:", invoice["payment_url"])

        # Payment Channel: accepts ONLY project_id and external_id
        channel = await payments.create_payment_channel(external_id="customer-42")
        print("Channel ID:", channel["id"])

    # Payout key: unified merchant balances and withdrawals
    async with PaymosAiohttpClient(
        api_key=os.environ["PAYMOS_PAYOUT_KEY"],        # rk_live_... or rk_test_...
        api_secret=os.environ["PAYMOS_PAYOUT_SECRET"],  # sk_live_... or sk_test_...
    ) as payouts:
        balances = await payouts.get_balances()
        print("Balances:", balances)


asyncio.run(main())
```

### 2. Reuse an Existing `aiohttp.ClientSession`

Injected sessions must be stateless and proxy-isolated (`cookie_jar=aiohttp.DummyCookieJar()`, `trust_env=False`, with no default `base_url`, `auth`, or sensitive headers):

```python
import os
import aiohttp
from aiohttp_paymos import PaymosAiohttpClient

async def fetch_with_shared_session() -> dict:
    async with aiohttp.ClientSession(
        cookie_jar=aiohttp.DummyCookieJar(),
        trust_env=False,
    ) as session:
        # Exiting the context manager leaves the caller-owned session open.
        async with PaymosAiohttpClient(
            api_key=os.environ["PAYMOS_PAYMENT_KEY"],
            api_secret=os.environ["PAYMOS_PAYMENT_SECRET"],
            session=session,
        ) as client:
            return await client.get_invoice("inv_74BPZFhr9qy9Uz2fbRkdJX")
```

### 3. Verify Paymos Webhooks in `aiohttp.web` (Middleware or Handler)

```python
import os
from aiohttp import web
from aiohttp_paymos import (
    EventDeduplicator,
    get_paymos_webhook_event,
    paymos_webhook_middleware,
)

deduplicator = EventDeduplicator(max_entries=10_000, ttl_seconds=86_400)


async def handle_paymos_webhook(request: web.Request) -> web.Response:
    event = get_paymos_webhook_event(request)
    if not deduplicator.try_acquire(event["event_id"]):
        return web.json_response({"received": True, "duplicate": True})

    if event["event_type"] == "invoice.paid":
        invoice_id = event["data"]["invoice_id"]
        # Mark order fulfilled idempotently using invoice_id
        _ = invoice_id

    return web.json_response({"received": True})


app = web.Application(
    middlewares=[
        paymos_webhook_middleware(
            secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
            previous_secret=os.environ.get("PAYMOS_WEBHOOK_SECRET_PREVIOUS"),
            paths=("/webhooks/paymos",),
            tolerance_seconds=300,
        )
    ]
)
app.router.add_post("/webhooks/paymos", handle_paymos_webhook)
```

Or verify inside an individual handler with `parse_paymos_webhook`:

```python
from aiohttp import web
from aiohttp_paymos import (
    WebhookError,
    parse_paymos_webhook,
    webhook_error_to_response,
)


async def direct_webhook_handler(request: web.Request) -> web.Response:
    try:
        event = await parse_paymos_webhook(
            request,
            secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
            previous_secret=os.environ.get("PAYMOS_WEBHOOK_SECRET_PREVIOUS"),
            tolerance_seconds=300,
        )
    except WebhookError as exc:
        return webhook_error_to_response(exc)

    return web.json_response({"event_id": event["event_id"], "received": True})
```

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & API Guide](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks) & [Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing) | [Terms](https://paymos.io/terms) | [Privacy](https://paymos.io/privacy)

## License

MIT — see [LICENSE](LICENSE). Maintained by **Paymos Labs** (`support@paymos.io`).
