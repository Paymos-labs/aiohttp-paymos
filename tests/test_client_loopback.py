"""Live aiohttp.web IPv4 + IPv6 [::1] loopback tests for PaymosAiohttpClient."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import gzip
import json
import socket
import time
from typing import Any

import aiohttp
from aiohttp import web
import pytest

from aiohttp_paymos import (
    PaymosAiohttpClient,
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    build_invoice_payload,
    build_payment_channel_payload,
    build_refund_payload,
    build_withdrawal_payload,
    validate_balances_response,
)


def _ipv6_loopback_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


class _LoopbackState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.redirect_target_hit = False
        self.retry_counter = 0
        self.post_500_counter = 0


def _build_mock_paymos_app(state: _LoopbackState) -> web.Application:
    app = web.Application()

    async def _record(request: web.Request) -> bytes:
        raw = await request.read()
        state.requests.append(
            {
                "method": request.method,
                "raw_path": request.raw_path,
                "path": request.path,
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": raw.decode("utf-8", errors="replace"),
            }
        )
        return raw

    async def handle_time(request: web.Request) -> web.Response:
        await _record(request)
        return web.json_response({"server_time": 1700000123})

    async def handle_redirect_302(request: web.Request) -> web.Response:
        await _record(request)
        return web.Response(status=302, headers={"Location": "/v1/invoices/inv_redirect_target"})

    async def handle_redirect_target(request: web.Request) -> web.Response:
        await _record(request)
        state.redirect_target_hit = True
        return web.json_response({"invoice_id": "inv_should_never_be_reached"})

    async def handle_stall_stream(request: web.Request) -> web.StreamResponse:
        await _record(request)
        resp = web.StreamResponse(status=200, headers={"Content-Type": "application/json"})
        await resp.prepare(request)
        try:
            for _ in range(30):
                await resp.write(b" ")
                await asyncio.sleep(0.08)
            await resp.write_eof()
        except (ConnectionResetError, asyncio.CancelledError, OSError):
            pass
        return resp

    async def handle_oversized_cl(request: web.Request) -> web.Response:
        await _record(request)
        big = b"{" + b" " * 4096 + b"}"
        return web.Response(status=200, body=big, headers={"Content-Type": "application/json"})

    async def handle_oversized_chunked(request: web.Request) -> web.StreamResponse:
        await _record(request)
        resp = web.StreamResponse(status=200, headers={"Content-Type": "application/json"})
        resp.enable_chunked_encoding()
        await resp.prepare(request)
        try:
            for _ in range(10):
                await resp.write(b"a" * 512)
            await resp.write_eof()
        except (ConnectionResetError, asyncio.CancelledError, OSError):
            pass
        return resp

    async def handle_gzip_ok(request: web.Request) -> web.Response:
        await _record(request)
        raw = json.dumps(
            {
                "invoice_id": "inv_gzip_ok",
                "status": "paid",
                "payment_url": "https://checkout.paymos.io/invoice/inv_gzip_ok",
            }
        ).encode("utf-8")
        gz = gzip.compress(raw)
        return web.Response(
            status=200,
            body=gz,
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        )

    async def handle_gzip_bomb(request: web.Request) -> web.Response:
        await _record(request)
        # Compresses to a tiny payload (<200 bytes) but expands past 1024-byte response cap.
        raw = b'{"pad":"' + (b"x" * 16384) + b'"}'
        gz = gzip.compress(raw)
        return web.Response(
            status=200,
            body=gz,
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        )

    async def handle_retry_429(request: web.Request) -> web.Response:
        await _record(request)
        state.retry_counter += 1
        if state.retry_counter == 1:
            return web.Response(
                status=429,
                body=json.dumps(
                    {
                        "type": "about:blank",
                        "title": "Too Many Requests",
                        "status": 429,
                        "detail": "Rate limit exceeded.",
                        "code": "rate_limit",
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/problem+json; charset=utf-8",
                    "Retry-After": "0",
                },
            )
        return web.json_response(
            {
                "invoice_id": "inv_retry_ok",
                "status": "paid",
                "payment_url": "https://checkout.paymos.io/invoice/inv_retry_ok",
            }
        )

    async def handle_bad_checkout_url(request: web.Request) -> web.Response:
        await _record(request)
        return web.json_response(
            {
                "invoice_id": "inv_bad_checkout_url",
                "payment_url": "https://evil.example.com/invoice/inv_bad_checkout_url",
            }
        )

    async def handle_error_leak(request: web.Request) -> web.Response:
        await _record(request)
        return web.Response(
            status=400,
            body=json.dumps(
                {
                    "type": "https://paymos.io/docs/errors/codes#validation_failed",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": "Rejected key sk_test_secret_leak_99",
                    "code": "validation_failed",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/problem+json; charset=utf-8"},
        )

    async def handle_invoice_get(request: web.Request) -> web.Response:
        await _record(request)
        inv_id = request.match_info["id"]
        if inv_id == "inv_missing_id":
            return web.Response(
                status=404,
                body=json.dumps(
                    {
                        "type": "about:blank",
                        "title": "Not Found",
                        "status": 404,
                        "detail": "Not found.",
                        "code": "not_found",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/problem+json; charset=utf-8"},
            )
        return web.json_response(
            {
                "invoice_id": inv_id,
                "status": "paid",
                "payment_url": f"https://checkout.paymos.io/invoice/{inv_id}",
            }
        )

    async def handle_invoices_list(request: web.Request) -> web.Response:
        await _record(request)
        cursor = request.query.get("cursor")
        if cursor == "cur_loop":
            return web.json_response({"items": [{"invoice_id": "inv_2"}], "next_cursor": "cur_loop"})
        if cursor == "page2":
            return web.json_response({"items": [{"invoice_id": "inv_p2"}], "next_cursor": "page3"})
        return web.json_response({"items": [{"invoice_id": "inv_p1"}], "next_cursor": "page2"})

    async def handle_invoice_create(request: web.Request) -> web.Response:
        raw = await _record(request)
        parsed = json.loads(raw.decode("utf-8"))
        if parsed.get("external_order_id") == "trigger-500":
            state.post_500_counter += 1
            return web.Response(
                status=500,
                body=json.dumps({"title": "Internal Server Error", "status": 500, "detail": "Boom."}).encode("utf-8"),
                headers={"Content-Type": "application/problem+json; charset=utf-8"},
            )
        return web.json_response(
            {
                "invoice_id": "inv_created_1",
                "project_id": parsed["project_id"],
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": "https://pay.paymos.io/i/inv_created_1",
                "order": {
                    "external_id": parsed["external_order_id"],
                    "amount": parsed["amount"],
                    "currency": parsed["currency"],
                },
                "created_at": 1700000000,
                "updated_at": 1700000000,
            },
            status=201,
        )

    async def handle_invoice_cancel(request: web.Request) -> web.Response:
        raw = await _record(request)
        parsed = json.loads(raw.decode("utf-8"))
        return web.json_response(
            {
                "invoice_id": request.match_info["id"],
                "status": "cancelled",
                "reason": parsed.get("reason"),
            }
        )

    async def handle_channel_create(request: web.Request) -> web.Response:
        raw = await _record(request)
        parsed = json.loads(raw.decode("utf-8"))
        return web.json_response(
            {
                "id": "pch_1",
                "project_id": parsed["project_id"],
                "external_id": parsed["external_id"],
                "status": "active",
                "is_test": True,
                "created_at": 1700000000,
            },
            status=201,
        )

    async def handle_balances(request: web.Request) -> web.Response:
        await _record(request)
        return web.json_response(
            [
                {"currency": "USDT", "available": "1024.50"},
                {"currency": "XAUT", "available": "0.123456"},
            ]
        )

    async def handle_withdrawal_create(request: web.Request) -> web.Response:
        raw = await _record(request)
        parsed = json.loads(raw.decode("utf-8"))
        return web.json_response(
            {
                "withdrawal_id": "wdr_1",
                "external_order_id": parsed["external_order_id"],
                "status": "created",
                "is_final": False,
                "is_test": True,
                "amount": parsed["amount"],
                "currency": parsed["currency"],
                "network": parsed["network"],
                "destination_address": parsed["destination_address"],
                "created_at": 1700000000,
            },
            status=201,
        )

    async def handle_refund_create(request: web.Request) -> web.Response:
        raw = await _record(request)
        parsed = json.loads(raw.decode("utf-8"))
        return web.json_response(
            {
                "withdrawal_id": "wdr_ref_1",
                "invoice_id": parsed["invoice_id"],
                "mode": parsed["mode"],
                "external_order_id": parsed["external_order_id"],
                "amount": "10.50",
                "currency": "USDT",
                "network": "TON",
                "status": "created",
                "first_sender": "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
                "created_at": 1700000000,
                "type": "refund",
                "project_id": "prj_1",
            },
            status=201,
        )

    app.router.add_get("/v1/time", handle_time)
    app.router.add_get("/v1/invoices/inv_redirect_302", handle_redirect_302)
    app.router.add_get("/v1/invoices/inv_redirect_target", handle_redirect_target)
    app.router.add_get("/v1/invoices/inv_stall_stream", handle_stall_stream)
    app.router.add_get("/v1/invoices/inv_oversized_cl", handle_oversized_cl)
    app.router.add_get("/v1/invoices/inv_oversized_chunked", handle_oversized_chunked)
    app.router.add_get("/v1/invoices/inv_gzip_ok", handle_gzip_ok)
    app.router.add_get("/v1/invoices/inv_gzip_bomb", handle_gzip_bomb)
    app.router.add_get("/v1/invoices/inv_retry_429", handle_retry_429)
    app.router.add_get("/v1/invoices/inv_bad_checkout_url", handle_bad_checkout_url)
    app.router.add_get("/v1/invoices/inv_error_leak", handle_error_leak)
    app.router.add_get("/v1/invoices/{id}", handle_invoice_get)
    app.router.add_get("/v1/invoices", handle_invoices_list)
    app.router.add_post("/v1/invoices", handle_invoice_create)
    app.router.add_post("/v1/invoices/{id}/cancel", handle_invoice_cancel)
    app.router.add_post("/v1/payment-channels", handle_channel_create)
    app.router.add_get("/v1/balances", handle_balances)
    app.router.add_post("/v1/withdrawals", handle_withdrawal_create)
    app.router.add_post("/v1/refunds", handle_refund_create)
    return app


def test_loopback_ipv4_full_wire_contracts_and_security() -> None:
    async def _run() -> None:
        state = _LoopbackState()
        app = _build_mock_paymos_app(state)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base_url = f"http://127.0.0.1:{port}"

            # Loopback HTTP refused without allow_insecure_loopback=True
            with pytest.raises(PaymosConfigurationError):
                PaymosAiohttpClient("pk_test_k", "sk_test_s", base_url=base_url, allow_insecure_loopback=False)

            # Unsigned fetch_server_time sends ZERO auth headers
            ts = await PaymosAiohttpClient.fetch_server_time(
                base_url=base_url,
                allow_insecure_loopback=True,
            )
            assert ts == 1700000123
            last_time = state.requests[-1]
            assert "authorization" not in last_time["headers"]
            assert "x-request-timestamp" not in last_time["headers"]

            async with PaymosAiohttpClient(
                "pk_test_k",
                "sk_test_s",
                project_id="prj_1",
                base_url=base_url,
                allow_insecure_loopback=True,
                base_delay_seconds=0.01,
            ) as payments, PaymosAiohttpClient(
                "rk_test_k",
                "sk_test_s",
                base_url=base_url,
                allow_insecure_loopback=True,
            ) as payouts:
                # Instance get_time() also unsigned
                time_resp = await payments.get_time()
                assert time_resp == {"server_time": 1700000123}
                assert "authorization" not in state.requests[-1]["headers"]

                # Redirect blocked without following
                with pytest.raises(PaymosRedirectError) as redir_exc:
                    await payments.get_invoice("inv_redirect_302")
                assert redir_exc.value.status == 302
                assert state.redirect_target_hit is False

                # Gzip auto_decompress works cleanly
                gz_inv = await payments.get_invoice("inv_gzip_ok")
                assert gz_inv["invoice_id"] == "inv_gzip_ok"

                # Retry on 429 honoring Retry-After
                retried = await payments.get_invoice("inv_retry_429")
                assert retried["invoice_id"] == "inv_retry_ok"
                assert state.retry_counter == 2

                # POST 500 MUST NOT retry (non-idempotent)
                with pytest.raises(PaymosApiError) as err500:
                    await payments.create_invoice(
                        amount="10.00", currency="USD", external_order_id="trigger-500"
                    )
                assert err500.value.status == 500
                assert state.post_500_counter == 1

                # Bad checkout payment_url rejected
                with pytest.raises(PaymosError):
                    await payments.get_invoice("inv_bad_checkout_url")

                # Error redaction on RFC 9457 ProblemDetails
                with pytest.raises(PaymosApiError) as leak_exc:
                    await payments.get_invoice("inv_error_leak")
                assert leak_exc.value.status == 400
                assert "sk_test_secret_leak_99" not in str(leak_exc.value)
                assert "sk_test_secret_leak_99" not in leak_exc.value.detail
                assert "[REDACTED]" in leak_exc.value.detail

                # Exact RFC 3986 query string preservation over the wire (prj%2Fa untouched!)
                await payments.list_invoices(
                    project_id="prj/a",
                    limit=50,
                    status=["paid_over", "paid"],
                )
                assert (
                    state.requests[-1]["raw_path"]
                    == "/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
                )

                # Invoice create & cancel wire contract
                created = await payments.create_invoice(
                    amount="47.00", currency="USD", external_order_id="ord-1"
                )
                assert created["payment_url"] == "https://pay.paymos.io/i/inv_created_1"

                cancelled = await payments.cancel_invoice("inv_created_1", "Customer cancelled")
                assert cancelled["status"] == "cancelled"
                assert cancelled["reason"] == "Customer cancelled"
                with pytest.raises(PaymosConfigurationError):
                    await payments.cancel_invoice("inv_created_1", "   ")
                with pytest.raises(PaymosConfigurationError):
                    await payments.cancel_invoice("inv_created_1", "x" * 501)
                with pytest.raises(PaymosConfigurationError):
                    await payments.get_invoice("not_inv_prefixed")

                # Payment Channel create strictly project_id + external_id ONLY (NO network)
                ch = await payments.create_payment_channel("prj_1", "cust-42")
                assert ch["id"] == "pch_1"
                last_ch_body = json.loads(state.requests[-1]["body"])
                assert last_ch_body == {"project_id": "prj_1", "external_id": "cust-42"}
                assert "network" not in last_ch_body
                with pytest.raises(PaymosConfigurationError):
                    await payments.create_payment_channel("prj_1", "cust-42", network="TRC20")

                # Balances strictly requires rk_* and top-level array
                with pytest.raises(PaymosConfigurationError):
                    await payments.get_balances()
                balances = await payouts.get_balances()
                assert balances == [
                    {"currency": "USDT", "available": "1024.50"},
                    {"currency": "XAUT", "available": "0.123456"},
                ]

                # Withdrawals: full token decimals, external_order_id up to 200, reject NEAR/SUI
                order_200 = "w" * 200
                wdr = await payouts.create_withdrawal(
                    destination_address="0x1111111111111111111111111111111111111111",
                    network="ERC20",
                    currency="XAUT",
                    amount="0.123456789012345678",
                    external_order_id=order_200,
                )
                assert wdr["amount"] == "0.123456789012345678"
                assert wdr["external_order_id"] == order_200
                with pytest.raises(PaymosConfigurationError):
                    await payouts.create_withdrawal(
                        destination_address="0x1111111111111111111111111111111111111111",
                        network="ERC20",
                        currency="USDT",
                        amount="10.00",
                        external_order_id="w" * 201,
                    )
                for dep_only in ("NEAR", "SUI"):
                    with pytest.raises(PaymosConfigurationError):
                        await payouts.create_withdrawal(
                            destination_address="some-address",
                            network=dep_only,
                            currency="USDT",
                            amount="10.00",
                            external_order_id="payout-bad",
                        )

                # Refund creation (pk_* required, server-calculated)
                ref = await payments.create_refund(
                    invoice_id="inv_created_1",
                    mode="overpayment",
                    external_order_id="ref-1",
                )
                assert ref["type"] == "refund"
                assert ref["mode"] == "overpayment"
                with pytest.raises(PaymosConfigurationError):
                    await payouts.create_refund(
                        invoice_id="inv_created_1",
                        mode="full",
                        external_order_id="ref-wrong-key",
                    )

                # Async pagination max_pages cap & repeated cursor rejection
                capped = [row async for row in payments.iter_invoices(limit=1, max_pages=2)]
                assert [r["invoice_id"] for r in capped] == ["inv_p1", "inv_p2"]
                with pytest.raises(PaymosError):
                    _ = [row async for row in payments.iter_invoices(limit=1, cursor="cur_loop", max_pages=5)]

                # 404 RFC 9457 ProblemDetails
                with pytest.raises(PaymosApiError) as not_found:
                    await payments.get_invoice("inv_missing_id")
                assert not_found.value.status == 404
                assert not_found.value.code == "not_found"
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_loopback_timeouts_size_caps_gzip_bomb_and_injected_session() -> None:
    async def _run() -> None:
        state = _LoopbackState()
        app = _build_mock_paymos_app(state)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base_url = f"http://127.0.0.1:{port}"

            # Stalled chunked stream hits monotonic deadline
            async with PaymosAiohttpClient(
                "pk_test_k",
                "sk_test_s",
                base_url=base_url,
                allow_insecure_loopback=True,
                timeout_seconds=0.35,
                max_retries=0,
            ) as fast_timeout_client:
                started = time.monotonic()
                with pytest.raises(PaymosTimeoutError):
                    await fast_timeout_client.get_invoice("inv_stall_stream")
                assert time.monotonic() - started < 1.5

            # Oversized Content-Length, oversized chunked stream, AND gzip decompression bomb
            async with PaymosAiohttpClient(
                "pk_test_k",
                "sk_test_s",
                base_url=base_url,
                allow_insecure_loopback=True,
                max_response_bytes=1024,
                max_retries=0,
            ) as capped_client:
                with pytest.raises(PaymosResponseTooLargeError):
                    await capped_client.get_invoice("inv_oversized_cl")
                with pytest.raises(PaymosResponseTooLargeError):
                    await capped_client.get_invoice("inv_oversized_chunked")
                with pytest.raises(PaymosResponseTooLargeError):
                    await capped_client.get_invoice("inv_gzip_bomb")

            # Caller-injected hardened session is reused and NOT closed on client exit
            shared = aiohttp.ClientSession(
                cookie_jar=aiohttp.DummyCookieJar(),
                trust_env=False,
            )
            try:
                async with PaymosAiohttpClient(
                    "pk_test_k",
                    "sk_test_s",
                    base_url=base_url,
                    allow_insecure_loopback=True,
                    session=shared,
                ) as injected_client:
                    inv = await injected_client.get_invoice("inv_shared_1")
                    assert inv["invoice_id"] == "inv_shared_1"
                assert shared.closed is False
            finally:
                await shared.close()

            # Unsafe injected sessions rejected upfront
            async with aiohttp.ClientSession(
                base_url="https://evil.example.com",
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as bad_base:
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=bad_base)
            async with aiohttp.ClientSession(
                headers={"Authorization": "HMAC-SHA256 pk_test_x:y"},
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as bad_hdr:
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=bad_hdr)
            async with aiohttp.ClientSession(
                headers={"X-Request-Timestamp": "1700000000"},
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as bad_ts:
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=bad_ts)
            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as bad_auth:
                bad_auth._default_auth = object()  # type: ignore[assignment]
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=bad_auth)
        finally:
            await runner.cleanup()

    asyncio.run(_run())


@pytest.mark.skipif(not _ipv6_loopback_available(), reason="IPv6 loopback ::1 unavailable")
def test_loopback_ipv6_bracketed_enabled_and_disabled() -> None:
    async def _run() -> None:
        state = _LoopbackState()
        app = _build_mock_paymos_app(state)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "::1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            ipv6_base_url = f"http://[::1]:{port}"

            # MUST fail when allow_insecure_loopback=False
            with pytest.raises(PaymosConfigurationError):
                PaymosAiohttpClient(
                    "pk_test_k",
                    "sk_test_s",
                    base_url=ipv6_base_url,
                    allow_insecure_loopback=False,
                )
            with pytest.raises(PaymosConfigurationError):
                await PaymosAiohttpClient.fetch_server_time(
                    base_url=ipv6_base_url,
                    allow_insecure_loopback=False,
                )

            # MUST succeed over real IPv6 [::1] when allow_insecure_loopback=True
            server_time = await PaymosAiohttpClient.fetch_server_time(
                base_url=ipv6_base_url,
                allow_insecure_loopback=True,
            )
            assert server_time == 1700000123

            async with PaymosAiohttpClient(
                "pk_test_k",
                "sk_test_s",
                project_id="prj_ipv6",
                base_url=ipv6_base_url,
                allow_insecure_loopback=True,
            ) as client:
                created = await client.create_invoice(
                    amount="25.00",
                    currency="USD",
                    external_order_id="ipv6-ord-1",
                )
                assert created["invoice_id"] == "inv_created_1"
                assert created["payment_url"] == "https://pay.paymos.io/i/inv_created_1"
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_payload_builders_and_balances_validation_fail_closed() -> None:
    # Strict 8-field invoice allowlist rejects extra fields
    with pytest.raises(PaymosConfigurationError):
        build_invoice_payload(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-1",
            callback_url="https://evil.example.com",
        )

    # Payment channel strictly project_id + external_id ONLY
    with pytest.raises(PaymosConfigurationError):
        build_payment_channel_payload(project_id="prj_1", external_id="c1", network="TRC20")

    # Withdrawal rejects NEAR/SUI and preserves up to 18 decimals + 200-char external_order_id
    wdr = build_withdrawal_payload(
        destination_address="0x1111111111111111111111111111111111111111",
        network="POLYGON",
        currency="USDT",
        amount="12.123456789012345678",
        external_order_id="x" * 200,
    )
    assert wdr["amount"] == "12.123456789012345678"
    assert len(wdr["external_order_id"]) == 200

    # Refund rejects forbidden client-calculated fields
    with pytest.raises(PaymosConfigurationError):
        build_refund_payload(
            invoice_id="inv_1",
            external_order_id="ref-1",
            mode="full",
            amount="10.00",
        )

    # Extreme-exponent Decimal / scientific strings fail fast without OOM
    for bad_amount in (
        Decimal("1e1000000000"),
        Decimal("1e-1000000000"),
        Decimal("NaN"),
        Decimal("Infinity"),
        "1e1000000000",
        "1_000.00",
        True,
        10**30,
    ):
        with pytest.raises(PaymosConfigurationError):
            build_invoice_payload(
                project_id="prj_1",
                amount=bad_amount,  # type: ignore[arg-type]
                currency="USD",
                external_order_id="ord-extreme",
            )
        with pytest.raises(PaymosConfigurationError):
            build_withdrawal_payload(
                destination_address="0x1111111111111111111111111111111111111111",
                network="ERC20",
                currency="USDT",
                amount=bad_amount,  # type: ignore[arg-type]
                external_order_id="wdr-extreme",
            )

    # Balances rejects wrapper objects, [null], non-string decimals, lowercase currencies
    assert validate_balances_response([{"currency": "USDT", "available": "0"}]) == [
        {"currency": "USDT", "available": "0"}
    ]
    for malformed in (
        {"balances": [{"currency": "USDT", "available": "10.00"}]},
        {"items": []},
        [None],
        "not-a-list",
        ["not-a-dict"],
        [{"currency": "USDT", "available": 10.5}],
        [{"currency": "USDT", "available": "-1.00"}],
        [{"currency": "USDT", "available": "NaN"}],
        [{"currency": "usdt", "available": "10.00"}],
        [{"currency": "", "available": "10.00"}],
    ):
        with pytest.raises(PaymosError):
            validate_balances_response(malformed)
