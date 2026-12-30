"""Comprehensive regression suite covering all 15 Round-1 hostile audit findings + shared redactor checks."""

from __future__ import annotations

import asyncio
import gzip
import json
from pathlib import Path
from typing import Any
import zlib

import aiohttp
from aiohttp import http_exceptions as aiohttp_http_exceptions
from aiohttp import web
from multidict import CIMultiDict
import pytest

from aiohttp_paymos import (
    PAYMOS_WEBHOOK_IS_DUPLICATE_KEY,
    REDACTED,
    EventDeduplicator,
    FieldError,
    PaymosAiohttpClient,
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    build_problem_details,
    build_webhook_signature_header,
    contains_lone_surrogate,
    encode_path_segment,
    get_paymos_webhook_event,
    parse_paymos_webhook,
    parse_problem_details,
    parse_problem_details_or_fallback,
    paymos_webhook_middleware,
    read_limited_request_body,
    redact_secrets,
    scrub_control_chars,
    sign_request,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_invoice_id,
    verify_webhook_signature_detailed,
)


def _event_body(event_id: str = "evt_reg_1", ts: int = 1700000000) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_1", "status": "paid", "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# CRITICAL #1 & CRITICAL #2: Unrelated encoded routes + path smuggling attacks
# ---------------------------------------------------------------------------


def test_c01_c02_unrelated_encoded_routes_pass_and_smuggled_webhook_paths_fail_closed() -> None:
    async def _run() -> None:
        secret = "whsec_c01_c02_secret"
        now = 1700000000
        webhook_hits = 0

        async def webhook_handler(request: web.Request) -> web.Response:
            nonlocal webhook_hits
            webhook_hits += 1
            ev = get_paymos_webhook_event(request)
            return web.json_response({"ok": True, "event_id": ev["event_id"]})

        async def item_handler(request: web.Request) -> web.Response:
            return web.json_response({"slug": request.match_info["slug"]})

        async def short_handler(request: web.Request) -> web.Response:
            return web.json_response({"code": request.match_info["code"]})

        app = web.Application(
            middlewares=[
                paymos_webhook_middleware(
                    secret=secret,
                    paths=("/webhooks/paymos",),
                    now_provider=lambda: now,
                )
            ]
        )
        app.router.add_post("/webhooks/paymos", webhook_handler)
        app.router.add_get("/items/{slug}", item_handler)
        app.router.add_get("/w/{code}", short_handler)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base = f"http://127.0.0.1:{port}"
            body = _event_body("evt_c02", now)
            valid_sig = build_webhook_signature_header(secret, now, body)

            async with aiohttp.ClientSession() as session:
                # CRITICAL #1: Unrelated routes with literal '%' (%25) or deep encoding MUST NOT be hijacked!
                for raw_path, expected_val in (
                    ("/items/50%25off", "50%off"),
                    ("/items/100%25", "100%"),
                    ("/w/p%25", "p%"),
                ):
                    async with session.get(f"{base}{raw_path}") as r:
                        assert r.status == 200, f"Unrelated route {raw_path} hijacked with {r.status}"
                        payload = await r.json()
                        assert expected_val in payload.values()

                # Deeply nested unrelated route also passes to app (never 401 from webhook middleware)
                async with session.get(f"{base}/items/%2525252525252561") as r:
                    assert r.status == 200

                # Deeply nested protected route still fails closed with 401
                async with session.post(
                    f"{base}/webhooks/%2525252525252570aymos",
                    data=body,
                    headers={"X-Webhook-Signature": valid_sig},
                ) as r:
                    assert r.status == 401

                # CRITICAL #2: Smuggled protected paths fail closed with 401 EVEN WITH valid signature!
                smuggled_raw_paths = (
                    "/webhooks/%70aymos",
                    "/webhooks/paymos////",
                    "/webhooks;a=1/paymos",
                    "/foo;bar=1/../webhooks/paymos",
                    "//webhooks/paymos",
                )
                for raw_attack in smuggled_raw_paths:
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    raw_req = (
                        f"POST {raw_attack} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"X-Webhook-Signature: {valid_sig}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + body
                    writer.write(raw_req)
                    await writer.drain()
                    raw_resp = await reader.read()
                    writer.close()
                    await writer.wait_closed()
                    head_text = raw_resp.partition(b"\r\n\r\n")[0].decode("latin1")
                    assert head_text.startswith("HTTP/1.1 401 "), f"Smuggled path {raw_attack} returned: {head_text}"
                    assert "application/problem+json; charset=utf-8" in head_text.lower()

                assert webhook_hits == 0

                # Canonical protected path succeeds
                async with session.post(
                    f"{base}/webhooks/paymos",
                    data=body,
                    headers={"X-Webhook-Signature": valid_sig},
                ) as r:
                    assert r.status == 200
                    assert webhook_hits == 1
        finally:
            await runner.cleanup()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# HIGH #3 & MEDIUM #11: Content-Encoding rejection, framing errors, pre-read body
# ---------------------------------------------------------------------------


def test_h03_m11_content_encoding_framing_errors_and_preread_request_body() -> None:
    async def _run() -> None:
        secret = "whsec_h03_m11_secret"
        now = 1700000000

        @web.middleware
        async def preread_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
            if request.path == "/webhooks/preread":
                await request.read()
            return await handler(request)

        async def ok_handler(request: web.Request) -> web.Response:
            ev = get_paymos_webhook_event(request)
            return web.json_response({"event_id": ev["event_id"]})

        app = web.Application(
            middlewares=[
                preread_middleware,
                paymos_webhook_middleware(
                    secret=secret,
                    paths=("/webhooks/paymos", "/webhooks/preread"),
                    max_body_bytes=512,
                    now_provider=lambda: now,
                ),
            ]
        )
        app.router.add_post("/webhooks/paymos", ok_handler)
        app.router.add_post("/webhooks/preread", ok_handler)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base = f"http://127.0.0.1:{port}"
            body = _event_body("evt_h03", now)
            sig = build_webhook_signature_header(secret, now, body)

            async with aiohttp.ClientSession() as session:
                # Non-identity Content-Encoding rejected with RFC 9457 415 BEFORE reading body
                for bad_enc in ("gzip", "deflate", "GZIP", "identity, gzip"):
                    async with session.post(
                        f"{base}/webhooks/paymos",
                        data=body,
                        headers={
                            "X-Webhook-Signature": sig,
                            "Content-Encoding": bad_enc,
                        },
                    ) as r:
                        assert r.status == 415
                        assert r.headers["Content-Type"] == "application/problem+json; charset=utf-8"
                        prob = await r.json()
                        assert prob["code"] == "unsupported_media_type"

                # Brotli is rejected either by our middleware (415, when Brotli is installed)
                # or fail-closed at aiohttp's parser layer (400, when optional Brotli is absent).
                async with session.post(
                    f"{base}/webhooks/paymos",
                    data=body,
                    headers={
                        "X-Webhook-Signature": sig,
                        "Content-Encoding": "br",
                    },
                ) as r:
                    assert r.status in (400, 415)
                    if r.status == 415:
                        assert r.headers["Content-Type"] == "application/problem+json; charset=utf-8"
                        prob = await r.json()
                        assert prob["code"] == "unsupported_media_type"

                # Explicit Content-Encoding: identity accepted
                async with session.post(
                    f"{base}/webhooks/paymos",
                    data=body,
                    headers={"X-Webhook-Signature": sig, "Content-Encoding": "identity"},
                ) as r:
                    assert r.status == 200

                # MEDIUM #11: Pre-read request body (via outer middleware await request.read()) still verifies 200!
                async with session.post(
                    f"{base}/webhooks/preread",
                    data=body,
                    headers={"X-Webhook-Signature": sig},
                ) as r:
                    assert r.status == 200
                    assert (await r.json())["event_id"] == "evt_h03"

                # Oversized pre-read body still raises 413
                big = b"{" + b" " * 700 + b"}"
                big_sig = build_webhook_signature_header(secret, now, big)
                async with session.post(
                    f"{base}/webhooks/preread",
                    data=big,
                    headers={"X-Webhook-Signature": big_sig},
                ) as r:
                    assert r.status == 413

            # Malformed chunked stream / HttpProcessingError & HTTPRequestEntityTooLarge mapped cleanly (never 500)
            class _BadPayloadContent:
                async def iter_chunked(self, _n: int) -> Any:
                    raise aiohttp_http_exceptions.TransferEncodingError("bad chunk")
                    yield b""  # pragma: no cover

            class _TooLargeContent:
                async def iter_chunked(self, _n: int) -> Any:
                    raise web.HTTPRequestEntityTooLarge(max_size=100, actual_size=200)
                    yield b""  # pragma: no cover

            class _MockReq:
                def __init__(self, content: Any) -> None:
                    self.headers = CIMultiDict()
                    self.content = content
                    self._read_bytes = None

            with pytest.raises(WebhookPayloadError):
                await read_limited_request_body(_MockReq(_BadPayloadContent()), max_body_bytes=512)  # type: ignore[arg-type]
            with pytest.raises(WebhookPayloadTooLargeError):
                await read_limited_request_body(_MockReq(_TooLargeContent()), max_body_bytes=512)  # type: ignore[arg-type]

            # Direct parse_paymos_webhook also rejects non-identity Content-Encoding before body read
            class _GzipMockReq:
                headers = CIMultiDict([("X-Webhook-Signature", sig), ("Content-Encoding", "gzip")])
                content = _BadPayloadContent()
                _read_bytes = None

            with pytest.raises(WebhookUnsupportedMediaTypeError):
                await parse_paymos_webhook(_GzipMockReq(), secret=secret, now_seconds=now)  # type: ignore[arg-type]
        finally:
            await runner.cleanup()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# HIGH #4, MEDIUM #9, MEDIUM #10: Injected session hardening, TimeoutError, bounded decompression
# ---------------------------------------------------------------------------


def test_h04_m09_m10_injected_session_revalidation_timeout_and_bounded_decompression() -> None:
    async def _run() -> None:
        app = web.Application()
        seen_accept_encoding: list[str] = []

        async def handle_deflate_zlib(request: web.Request) -> web.Response:
            seen_accept_encoding.append(request.headers.get("Accept-Encoding", ""))
            raw = json.dumps({"invoice_id": "inv_dz", "payment_url": "https://pay.paymos.io/i/inv_dz"}).encode("utf-8")
            return web.Response(
                status=200,
                body=zlib.compress(raw),
                headers={"Content-Type": "application/json", "Content-Encoding": "deflate"},
            )

        async def handle_deflate_raw(request: web.Request) -> web.Response:
            raw = json.dumps({"invoice_id": "inv_dr", "payment_url": "https://pay.paymos.io/i/inv_dr"}).encode("utf-8")
            co = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            return web.Response(
                status=200,
                body=co.compress(raw) + co.flush(),
                headers={"Content-Type": "application/json", "Content-Encoding": "deflate"},
            )

        async def handle_gzip_10mb_bomb(_request: web.Request) -> web.Response:
            # 10 MiB of zeros compresses to ~10 KiB wire bytes; manual bounded decompression MUST cap RAM!
            gz = gzip.compress(b"0" * (10 * 1024 * 1024))
            return web.Response(
                status=200,
                body=gz,
                headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
            )

        async def handle_unsupported_br(_request: web.Request) -> web.Response:
            return web.Response(
                status=200,
                body=b"not-br",
                headers={"Content-Type": "application/json", "Content-Encoding": "br"},
            )

        async def handle_truncated_gzip(_request: web.Request) -> web.Response:
            gz = gzip.compress(b'{"invoice_id":"inv_trunc"}')[:-8]
            return web.Response(
                status=200,
                body=gz,
                headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
            )

        async def handle_plain(request: web.Request) -> web.Response:
            seen_accept_encoding.append(request.headers.get("Accept-Encoding", ""))
            return web.json_response({"invoice_id": "inv_plain", "payment_url": "https://pay.paymos.io/i/inv_plain"})

        app.router.add_get("/v1/invoices/inv_dz", handle_deflate_zlib)
        app.router.add_get("/v1/invoices/inv_dr", handle_deflate_raw)
        app.router.add_get("/v1/invoices/inv_bomb", handle_gzip_10mb_bomb)
        app.router.add_get("/v1/invoices/inv_br", handle_unsupported_br)
        app.router.add_get("/v1/invoices/inv_trunc", handle_truncated_gzip)
        app.router.add_get("/v1/invoices/inv_plain", handle_plain)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base_url = f"http://127.0.0.1:{port}"

            # HIGH #4: Default CookieJar, trust_env=True, _default_proxy, _default_proxy_auth, forbidden headers rejected
            async with aiohttp.ClientSession() as default_jar_sess:
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=default_jar_sess)

            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar(), trust_env=True) as env_sess:
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=env_sess)

            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as proxy_sess:
                proxy_sess._default_proxy = "http://127.0.0.1:8888"  # type: ignore[assignment]
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=proxy_sess)

            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as proxy_auth_sess:
                proxy_auth_sess._default_proxy_auth = object()  # type: ignore[assignment]
                with pytest.raises(PaymosConfigurationError):
                    PaymosAiohttpClient("pk_test_k", "sk_test_s", session=proxy_auth_sess)

            for bad_hdr in (
                "Cookie",
                "Proxy-Authorization",
                "Host",
                "X-" + "Api-Key",
                "X-Webhook-Signature",
                "Content-Length",
                "Transfer-Encoding",
            ):
                async with aiohttp.ClientSession(
                    cookie_jar=aiohttp.DummyCookieJar(),
                    headers={bad_hdr: "val"},
                ) as hdr_sess:
                    with pytest.raises(PaymosConfigurationError):
                        PaymosAiohttpClient("pk_test_k", "sk_test_s", session=hdr_sess)

            # HIGH #4: Re-validated on EVERY request (catching post-init mutation!)
            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar(), trust_env=False) as mut_sess:
                client = PaymosAiohttpClient(
                    "pk_test_k",
                    "sk_test_s",
                    base_url=base_url,
                    allow_insecure_loopback=True,
                    session=mut_sess,
                )
                inv = await client.get_invoice("inv_plain")
                assert inv["invoice_id"] == "inv_plain"
                mut_sess.headers["Cookie"] = "session=hijack"
                with pytest.raises(PaymosConfigurationError):
                    await client.get_invoice("inv_plain")

            # MEDIUM #9: Builtin TimeoutError (Python 3.10 ServerTimeoutError base) caught as PaymosTimeoutError
            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar(), trust_env=False) as to_sess:
                async def _raise_builtin_timeout(*_a: Any, **_kw: Any) -> Any:
                    raise TimeoutError("simulated aiohttp ServerTimeoutError")

                to_sess.request = _raise_builtin_timeout  # type: ignore[method-assign]
                client_to = PaymosAiohttpClient(
                    "pk_test_k",
                    "sk_test_s",
                    base_url=base_url,
                    allow_insecure_loopback=True,
                    session=to_sess,
                    max_retries=0,
                )
                with pytest.raises(PaymosTimeoutError):
                    await client_to.get_invoice("inv_plain")

            # MEDIUM #10: Bounded manual streaming decompression
            async with PaymosAiohttpClient(
                "pk_test_k",
                "sk_test_s",
                base_url=base_url,
                allow_insecure_loopback=True,
                max_response_bytes=4096,
                max_retries=0,
            ) as dec_client:
                assert (await dec_client.get_invoice("inv_dz"))["invoice_id"] == "inv_dz"
                assert seen_accept_encoding[-1] == "gzip, deflate"
                assert (await dec_client.get_invoice("inv_dr"))["invoice_id"] == "inv_dr"
                with pytest.raises(PaymosResponseTooLargeError):
                    await dec_client.get_invoice("inv_bomb")
                with pytest.raises(PaymosError, match="Unsupported Content-Encoding"):
                    await dec_client.get_invoice("inv_br")
                with pytest.raises(PaymosError, match="truncated|decompress"):
                    await dec_client.get_invoice("inv_trunc")

            # auto_decompress=False sends Accept-Encoding: identity and rejects compressed responses
            async with PaymosAiohttpClient(
                "pk_test_k",
                "sk_test_s",
                base_url=base_url,
                allow_insecure_loopback=True,
                auto_decompress=False,
                max_retries=0,
            ) as raw_client:
                assert (await raw_client.get_invoice("inv_plain"))["invoice_id"] == "inv_plain"
                assert seen_accept_encoding[-1] == "identity"
                with pytest.raises(PaymosError, match="auto_decompress=False"):
                    await raw_client.get_invoice("inv_dz")
        finally:
            await runner.cleanup()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# HIGH #5, HIGH #6, MEDIUM #8, LOW #13, LOW #14: Dedup order, verification order, resolver gating
# ---------------------------------------------------------------------------


def test_h05_h06_m08_l13_l14_dedup_ordering_oracle_order_http_exception_and_resolver_gating() -> None:
    # HIGH #5: Replaying old event MUST NOT move_to_end and evict fresh unexpired events
    now_clock = [100.0]
    dedup = EventDeduplicator(max_entries=2, ttl_seconds=60.0, clock=lambda: now_clock[0])
    assert dedup.try_acquire("evt_old") is True
    now_clock[0] = 110.0
    assert dedup.try_acquire("evt_fresh") is True
    # Replaying evt_old via seen() and try_acquire() must NOT refresh its insertion position
    assert dedup.seen("evt_old") is True
    assert dedup.try_acquire("evt_old") is False
    now_clock[0] = 120.0
    assert dedup.try_acquire("evt_newest") is True
    # evt_old (oldest) must be evicted, NOT evt_fresh!
    assert dedup.seen("evt_old") is False
    assert dedup.seen("evt_fresh") is True
    assert dedup.seen("evt_newest") is True

    # HIGH #6: max_body_bytes and skew checked BEFORE secret validation (no 413-vs-401 or stale-body oracle)
    ts = 1700000000
    body = _event_body("evt_h06", ts)
    stale_hdr = build_webhook_signature_header("whsec_any_key", ts - 1000, body)
    fresh_hdr = build_webhook_signature_header("whsec_any_key", ts, body)

    res_oversized_no_secret = verify_webhook_signature_detailed(
        body, fresh_hdr, None, now_seconds=ts, max_body_bytes=16
    )
    assert res_oversized_no_secret.reason == "payload_too_large"

    res_stale_no_secret = verify_webhook_signature_detailed(
        body, stale_hdr, None, tolerance_seconds=300, now_seconds=ts
    )
    assert res_stale_no_secret.reason == "timestamp_skew"

    res_fresh_no_secret = verify_webhook_signature_detailed(
        body, fresh_hdr, None, tolerance_seconds=300, now_seconds=ts
    )
    assert res_fresh_no_secret.reason == "invalid_secret"

    # MEDIUM #8, LOW #13, LOW #14 over live aiohttp.web
    async def _run() -> None:
        secret = "whsec_m08_l13_l14"
        resolver_calls = 0

        def _resolver(_req: web.Request) -> str:
            nonlocal resolver_calls
            resolver_calls += 1
            return secret

        # Custom duck-typed deduplicator (NOT subclassing EventDeduplicator) with try_acquire
        class _CustomDedup:
            def __init__(self) -> None:
                self.items: set[str] = set()
                self.try_acquire_calls = 0

            def seen(self, event_id: str) -> bool:
                return event_id in self.items

            def mark(self, event_id: str) -> None:
                self.items.add(event_id)

            def unmark(self, event_id: str) -> None:
                self.items.discard(event_id)

            def try_acquire(self, event_id: str) -> bool:
                self.try_acquire_calls += 1
                if event_id in self.items:
                    return False
                self.items.add(event_id)
                return True

        custom_dedup = _CustomDedup()

        async def handle_204(request: web.Request) -> web.Response:
            if request.get(PAYMOS_WEBHOOK_IS_DUPLICATE_KEY):
                return web.json_response({"duplicate": True})
            raise web.HTTPNoContent()

        async def handle_500_exc(_request: web.Request) -> web.Response:
            raise web.HTTPInternalServerError(text="boom")

        app = web.Application(
            middlewares=[
                paymos_webhook_middleware(
                    secret=_resolver,
                    paths=("/webhooks/nocontent", "/webhooks/err500"),
                    deduplicator=custom_dedup,
                    now_provider=lambda: ts,
                )
            ]
        )
        app.router.add_post("/webhooks/nocontent", handle_204)
        app.router.add_post("/webhooks/err500", handle_500_exc)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base = f"http://127.0.0.1:{port}"
            b1 = _event_body("evt_204", ts)
            s1 = build_webhook_signature_header(secret, ts, b1)
            b2 = _event_body("evt_500", ts)
            s2 = build_webhook_signature_header(secret, ts, b2)

            async with aiohttp.ClientSession() as session:
                # LOW #13: Unauthenticated junk MUST NOT invoke secret resolver!
                for bad_hdrs in (
                    {},
                    {"X-Webhook-Signature": "malformed"},
                    {"X-" + "Paymos-Signature": s1},
                    {"X-Webhook-Signature": s1, "Content-Encoding": "gzip"},
                ):
                    async with session.post(f"{base}/webhooks/nocontent", data=b1, headers=bad_hdrs) as r:
                        assert r.status in (401, 415)
                assert resolver_calls == 0

                # MEDIUM #8 + LOW #14: raise web.HTTPNoContent() keeps event marked via duck-typed try_acquire!
                async with session.post(
                    f"{base}/webhooks/nocontent",
                    data=b1,
                    headers={"X-Webhook-Signature": s1},
                ) as r:
                    assert r.status == 204
                assert resolver_calls == 1
                assert custom_dedup.try_acquire_calls == 1
                assert custom_dedup.seen("evt_204") is True

                async with session.post(
                    f"{base}/webhooks/nocontent",
                    data=b1,
                    headers={"X-Webhook-Signature": s1},
                ) as r:
                    assert r.status == 200
                    assert await r.json() == {"duplicate": True}

                # raise web.HTTPInternalServerError() DOES unmark event for retry!
                async with session.post(
                    f"{base}/webhooks/err500",
                    data=b2,
                    headers={"X-Webhook-Signature": s2},
                ) as r:
                    assert r.status == 500
                assert custom_dedup.seen("evt_500") is False
        finally:
            await runner.cleanup()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# HIGH #7, MEDIUM #12, LOW #15 + shared redactor & surrogate checks
# ---------------------------------------------------------------------------


def test_h07_m12_l15_redactor_escapes_colons_ellipsis_surrogates_paths_and_publish_yml() -> None:
    # HIGH #7a: 8-hex \UXXXXXXXX decoded BEFORE 4-hex \uXXXX
    for esc, needle in (
        (r"\U00000073k_test_eighthex99", "eighthex99"),
        (r"\U00000070k_live_eighthex99", "eighthex99"),
        (r"\U00000077hsec_eighthex99", "eighthex99"),
        (r"\\U00000073k_test_dbl8hex", "dbl8hex"),
    ):
        out = redact_secrets(f"err {esc}")
        assert needle not in out, f"Failed to redact 8-hex escape {esc}: {out!r}"
        assert REDACTED in out

    # HIGH #7b: Colon-separated Bearer/Basic/Token credentials vs JSON keys and prose
    for raw, needle in (
        ("Bear" + "er:eyJhbGciOiJIUzI1NiJ9.a.b", "eyJhbGci"),
        ("Bear" + "er: eyJhbGciOiJIUzI1NiJ9.a.b", "eyJhbGci"),
        ("Bas" + "ic:dXNlcjpwYXNzMTIz", "dXNlcjpw"),
        ("Token:secretVal9988", "secretVal9988"),
    ):
        out = redact_secrets(raw)
        assert needle not in out, f"Failed to redact colon auth {raw!r} -> {out!r}"
        assert REDACTED in out
    assert redact_secrets('{"token": "value"}') == '{"token": "value"}'
    assert redact_secrets("Token: expired") == "Token: expired"

    # HIGH #7c: v1=<64-hex> glued to trailing non-hex alnum
    hex64 = "c" * 64
    assert redact_secrets(f"v1={hex64}z") == f"v1={REDACTED}z"
    assert redact_secrets(f"v1={hex64}t=1700000000") == f"v1={REDACTED}t=1700000000"

    # Shared check 7(a): Base64 trailing '=' in JSON / quoted attributes MUST be redacted
    for raw, tok in (
        ('{"Auth' + 'orization":"Bas' + 'ic charset="}', "charset="),
        ('{"Auth' + 'orization":"Bas' + 'ic realm="}', "realm="),
        ('header="Bas' + 'ic scope=" next', "scope="),
        ('header="Bas' + 'ic scope="next', "scope="),
        ("Bas" + "ic charset='", "charset="),
    ):
        out = redact_secrets(raw)
        assert tok not in out, f"Leaked Base64 token in {raw!r} -> {out!r}"
        assert REDACTED in out
    assert redact_secrets('Basic realm="Paymos"') == 'Basic realm="Paymos"'
    assert redact_secrets('{"h":"Basic realm=\\"Paymos\\""}') == '{"h":"Basic realm=\\"Paymos\\""}'

    # Shared check 7(b): Trailing '...' / '..' ellipsis after Basic token MUST be redacted
    out_ell = redact_secrets("Auth failed: Bas" + "ic dXNlcjpwYXNz...")
    assert "dXNlcjpwYXNz" not in out_ell
    assert out_ell == f"Auth failed: Basic {REDACTED}..."
    out_ell_json = redact_secrets('{"m":"Bas' + 'ic dXNlcjpwYXNz.."}')
    assert "dXNlcjpwYXNz" not in out_ell_json

    # Shared check 7(c): scrub_control_chars strips lone surrogates; \ud800 JSON never crashes ProblemDetails/PaymosApiError
    assert contains_lone_surrogate(scrub_control_chars("a\ud800\udfffb")) is False
    assert scrub_control_chars("a\ud800\udfffb") == "ab"

    surrogate_json = (
        '{"type":"about:blank","title":"Bad \\ud800","status":400,'
        '"detail":"Fail \\ud800 input","code":"validation_failed",'
        '"errors":[{"code":"bad","field":"f\\ud800","message":"msg \\ud800"}]}'
    )
    parsed_pd = parse_problem_details(surrogate_json, expected_status=400)
    assert parsed_pd is not None
    assert contains_lone_surrogate(parsed_pd.detail) is False
    assert contains_lone_surrogate(parsed_pd.title) is False
    api_err = PaymosApiError(400, surrogate_json)
    assert api_err.status == 400
    assert contains_lone_surrogate(api_err.detail) is False
    # Also fallback parser with literal lone surrogate
    fb_pd = parse_problem_details_or_fallback(400, '{"detail":"\ud800"}')
    assert fb_pd.status == 400
    assert contains_lone_surrogate(fb_pd.detail) is False

    # MEDIUM #12: Anchored credential prefixes rejected across multi-pass decoded paths
    for leak_path in (
        "/v1/invoices/sk_live_other_key",
        "/v1/invoices/%73k_live_other_key",
        "/v1/invoices/pk_test_other_key",
        "/v1/invoices/whsec_other_secret",
        "/v1/invoices/wgt_public_key",
    ):
        with pytest.raises(ValueError):
            validate_api_path(leak_path)
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", leak_path)

    # LOW #15a: Trailing '.' on sk_test_. must NOT leak unredacted prefix
    assert redact_secrets("err sk_test_. ok") == f"err {REDACTED} ok"

    # LOW #15b: build_problem_details re-redacts passed FieldError against explicit non-prefixed secrets
    custom_secret = "opaqueCustomSecretValue99"
    pd_re = build_problem_details(
        400,
        "validation_failed",
        f"Failed for {custom_secret}",
        errors=(
            FieldError(
                code="invalid_value",
                field=f"field_{custom_secret}",
                message=f"Bad value {custom_secret}",
            ),
        ),
        secrets=(custom_secret,),
    )
    serialized = pd_re.to_json()
    assert custom_secret not in serialized
    assert serialized.count(REDACTED) >= 3

    # LOW #15c: publish.yml triggers ONLY on push tags v* (no duplicate release trigger)
    publish_yml = (
        Path(__file__).resolve().parent.parent / ".github" / "workflows" / "publish.yml"
    ).read_text(encoding="utf-8")
    assert 'tags:' in publish_yml
    assert '"v*"' in publish_yml
    assert "\n  release:" not in publish_yml


# ---------------------------------------------------------------------------
# Round-2 Regressions: R2-1, R2-2, R2-3, R2-4
# ---------------------------------------------------------------------------


def test_r2_1_english_ids_allowed_and_anchored_credentials_rejected() -> None:
    valid_english_ids = (
        "inv_orders_live_1",
        "inv_users_test_1",
        "inv_customers_live_99",
        "inv_task_live_1",
        "inv_work_test_1",
        "inv_desk_live_1",
        "inv_transfers_live_1",
        "inv_partners_test_2",
    )
    for good_id in valid_english_ids:
        assert validate_invoice_id(good_id) == good_id
        assert encode_path_segment(good_id) == good_id
        checkout_url = f"https://checkout.paymos.io/invoice/{good_id}"
        assert validate_hosted_checkout_url(checkout_url) == checkout_url
        api_path = f"/v1/invoices/{good_id}"
        assert validate_api_path(api_path) == api_path
        signed = sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", api_path)
        assert signed.authorization.startswith("HMAC-SHA256 pk_test_k:")

    rejected_paths = (
        "/v1/invoices/sk_live_leaked_other",
        "/v1/invoices/inv_sk_live_x",
        "/v1/invoices/%73k_live_x",
        "/v1/invoices/whsec_x",
        "/v1/invoices/wgt_x",
    )
    for bad_path in rejected_paths:
        with pytest.raises(ValueError):
            validate_api_path(bad_path)
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", bad_path)

    for bad_id in ("sk_live_leaked_other", "inv_sk_live_x", "whsec_x", "wgt_x"):
        with pytest.raises(ValueError):
            validate_invoice_id(bad_id)
        with pytest.raises(ValueError):
            encode_path_segment(bad_id)
        with pytest.raises(ValueError):
            validate_hosted_checkout_url(f"https://checkout.paymos.io/invoice/{bad_id}")


def test_r2_2_dot_normalized_prefix_smuggling_and_unrelated_webhook_sibling() -> None:
    async def _run() -> None:
        secret = "whsec_r2_2_secret"
        now = 1700000000

        async def webhook_handler(request: web.Request) -> web.Response:
            return web.json_response({"ok": True, "id": get_paymos_webhook_event(request)["event_id"]})

        async def passthrough_handler(request: web.Request) -> web.Response:
            return web.json_response({"path": request.path})

        app = web.Application(
            middlewares=[
                paymos_webhook_middleware(
                    secret=secret,
                    paths=("/webhooks/paymos",),
                    now_provider=lambda: now,
                )
            ]
        )
        app.router.add_post("/webhooks/paymos", webhook_handler)
        app.router.add_get("/items/{slug}", passthrough_handler)
        app.router.add_get("/webhooks/{provider}", passthrough_handler)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base = f"http://127.0.0.1:{port}"
            body = _event_body("evt_r2_2", now)
            valid_sig = build_webhook_signature_header(secret, now, body)

            # Dot-segment + over-encoded / trailing '%' smuggling targeting /webhooks/paymos MUST return 401
            for raw_attack in (
                "/foo/../webhooks/%2525252525252570aymos",
                "/foo/../webhooks/paymos%25",
                "/foo;a=1/../webhooks/%2525252525252570aymos",
            ):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                raw_req = (
                    f"POST {raw_attack} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"X-Webhook-Signature: {valid_sig}\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii") + body
                writer.write(raw_req)
                await writer.drain()
                raw_resp = await reader.read()
                writer.close()
                await writer.wait_closed()
                head_text = raw_resp.partition(b"\r\n\r\n")[0].decode("latin1")
                assert head_text.startswith("HTTP/1.1 401 "), f"Expected 401 for {raw_attack}, got {head_text}"

            # Unrelated routes (including sibling /webhooks/stripe%25) MUST still return 200
            async with aiohttp.ClientSession() as session:
                for ok_path in (
                    "/items/50%25off",
                    "/items/100%25",
                    "/items/%2525252525252561",
                    "/webhooks/stripe%25",
                ):
                    async with session.get(f"{base}{ok_path}") as r:
                        assert r.status == 200, f"Unrelated route {ok_path} returned {r.status}"
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_r2_3_r2_4_one_byte_raw_deflate_chunk_and_trailing_gzip_data_rejection() -> None:
    async def _run() -> None:
        app = web.Application()

        async def handle_one_byte_raw_deflate(request: web.Request) -> web.StreamResponse:
            raw = json.dumps(
                {"invoice_id": "inv_rd1b", "payment_url": "https://pay.paymos.io/i/inv_rd1b"}
            ).encode("utf-8")
            co = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            compressed = co.compress(raw) + co.flush()
            resp = web.StreamResponse(
                status=200,
                headers={"Content-Type": "application/json", "Content-Encoding": "deflate"},
            )
            resp.enable_chunked_encoding()
            await resp.prepare(request)
            # Deliver 1 byte at a time so the 2-byte zlib probe must accumulate before fallback
            await resp.write(compressed[:1])
            await asyncio.sleep(0.01)
            await resp.write(compressed[1:2])
            await asyncio.sleep(0.01)
            await resp.write(compressed[2:])
            await resp.write_eof()
            return resp

        async def handle_gzip_trailing_garbage(_request: web.Request) -> web.Response:
            raw = json.dumps(
                {"invoice_id": "inv_gz_tail", "payment_url": "https://pay.paymos.io/i/inv_gz_tail"}
            ).encode("utf-8")
            gz_plus_trailing = gzip.compress(raw) + b"TRAILING_GARBAGE"
            return web.Response(
                status=200,
                body=gz_plus_trailing,
                headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
            )

        async def handle_gzip_concatenated(_request: web.Request) -> web.Response:
            raw = json.dumps(
                {"invoice_id": "inv_gz_cat", "payment_url": "https://pay.paymos.io/i/inv_gz_cat"}
            ).encode("utf-8")
            concatenated = gzip.compress(raw) + gzip.compress(b"extra")
            return web.Response(
                status=200,
                body=concatenated,
                headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
            )

        app.router.add_get("/v1/invoices/inv_rd1b", handle_one_byte_raw_deflate)
        app.router.add_get("/v1/invoices/inv_gz_tail", handle_gzip_trailing_garbage)
        app.router.add_get("/v1/invoices/inv_gz_cat", handle_gzip_concatenated)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base_url = f"http://127.0.0.1:{port}"
            async with PaymosAiohttpClient(
                "pk_test_k",
                "sk_test_s",
                base_url=base_url,
                allow_insecure_loopback=True,
                max_retries=0,
            ) as client:
                # R2-3: 1-byte chunked raw deflate stream succeeds cleanly
                inv = await client.get_invoice("inv_rd1b")
                assert inv["invoice_id"] == "inv_rd1b"

                # R2-4: Trailing garbage or concatenated gzip member after EOF rejected
                with pytest.raises(PaymosError, match="unexpected trailing compressed data"):
                    await client.get_invoice("inv_gz_tail")
                with pytest.raises(PaymosError, match="unexpected trailing compressed data"):
                    await client.get_invoice("inv_gz_cat")
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_r10_a5_07_non_boolean_missing_and_ambiguous_is_test_fail_closed_before_dedup() -> None:
    """R10-A5-07: Reject missing, None, 1, 0, 'true', 'false', and dual-env v1 strictly BEFORE dedup."""
    from aiohttp_paymos.webhook import (
        WebhookEnvironmentMismatchError,
        classify_webhook_secret_environment,
        validate_webhook_secret_environment_parity,
        verify_webhook_signature_with_matched_secrets,
    )

    assert classify_webhook_secret_environment("whsec_live_abc") is False
    assert classify_webhook_secret_environment("whsec_test_abc") is True
    assert classify_webhook_secret_environment("whsec_generic_abc") is None
    assert classify_webhook_secret_environment("whsec_test") is None

    # Direct parity helper enforces strict type(raw_is_test) is bool
    for bad_data in (
        {},
        {"is_test": None},
        {"is_test": 1},
        {"is_test": 0},
        {"is_test": "true"},
        {"is_test": "false"},
        {"is_test": []},
    ):
        with pytest.raises(WebhookEnvironmentMismatchError):
            validate_webhook_secret_environment_parity(bad_data, "whsec_live_strict")
        with pytest.raises(WebhookEnvironmentMismatchError):
            validate_webhook_secret_environment_parity(bad_data, "whsec_test_strict")

    # Ambiguous dual-env match fails closed
    with pytest.raises(WebhookEnvironmentMismatchError):
        validate_webhook_secret_environment_parity(
            {"is_test": False}, ("whsec_live_a", "whsec_test_b")
        )

    async def _run() -> None:
        live_secret = "whsec_live_r10_strict_1"
        test_secret = "whsec_test_r10_strict_2"
        now = 1700000000
        try_acquire_calls = 0

        class _SpyDedup:
            def __init__(self) -> None:
                self.items: set[str] = set()

            def seen(self, event_id: str) -> bool:
                return event_id in self.items

            def mark(self, event_id: str) -> None:
                self.items.add(event_id)

            def unmark(self, event_id: str) -> None:
                self.items.discard(event_id)

            def try_acquire(self, event_id: str) -> bool:
                nonlocal try_acquire_calls
                try_acquire_calls += 1
                if event_id in self.items:
                    return False
                self.items.add(event_id)
                return True

        spy_dedup = _SpyDedup()
        handler_calls = 0

        async def _handler(request: web.Request) -> web.Response:
            nonlocal handler_calls
            handler_calls += 1
            return web.json_response({"ok": True, "id": get_paymos_webhook_event(request)["event_id"]})

        app = web.Application(
            middlewares=[
                paymos_webhook_middleware(
                    secret=live_secret,
                    previous_secret=test_secret,
                    paths=("/webhooks/paymos",),
                    deduplicator=spy_dedup,
                    now_provider=lambda: now,
                )
            ]
        )
        app.router.add_post("/webhooks/paymos", _handler)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            url = f"http://127.0.0.1:{port}/webhooks/paymos"

            async with aiohttp.ClientSession() as session:
                bad_datas: list[dict[str, Any]] = [
                    {"invoice_id": "inv_missing"},
                    {"invoice_id": "inv_none", "is_test": None},
                    {"invoice_id": "inv_int_1", "is_test": 1},
                    {"invoice_id": "inv_int_0", "is_test": 0},
                    {"invoice_id": "inv_str_t", "is_test": "true"},
                    {"invoice_id": "inv_str_f", "is_test": "false"},
                ]
                for idx, bad_data in enumerate(bad_datas):
                    body = json.dumps(
                        {
                            "event_id": f"evt_bad_{idx}",
                            "event_type": "invoice.paid",
                            "version": 1,
                            "occurred_at": now,
                            "data": bad_data,
                        },
                        separators=(",", ":"),
                    ).encode("utf-8")
                    for sec in (live_secret, test_secret):
                        sig = build_webhook_signature_header(sec, now, body)
                        async with session.post(url, data=body, headers={"X-Webhook-Signature": sig}) as r:
                            assert r.status == 403
                            assert r.headers["Content-Type"] == "application/problem+json; charset=utf-8"
                            assert r.headers["X-Content-Type-Options"] == "nosniff"
                            assert r.headers["Cache-Control"] == "no-store"
                            raw_txt = await r.text()
                            assert sec not in raw_txt
                            prob = json.loads(raw_txt)
                            assert prob["code"] == "environment_mismatch"
                            assert prob["status"] == 403

                # Dual-v1 matching BOTH whsec_live_* and whsec_test_* fails closed 403 even with bool is_test!
                dual_body = json.dumps(
                    {
                        "event_id": "evt_dual_ambig",
                        "event_type": "invoice.paid",
                        "version": 1,
                        "occurred_at": now,
                        "data": {"invoice_id": "inv_dual", "is_test": False},
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                dual_sig = build_webhook_signature_header(
                    live_secret, now, dual_body, secondary_secret=test_secret
                )
                res_dual, matched_dual = verify_webhook_signature_with_matched_secrets(
                    dual_body,
                    dual_sig,
                    live_secret,
                    previous_secret=test_secret,
                    now_seconds=now,
                )
                assert res_dual.valid is True
                assert set(matched_dual) == {live_secret, test_secret}

                async with session.post(url, data=dual_body, headers={"X-Webhook-Signature": dual_sig}) as r:
                    assert r.status == 403
                    assert (await r.json())["code"] == "environment_mismatch"

                assert try_acquire_calls == 0
                assert handler_calls == 0
                assert spy_dedup.items == set()
        finally:
            await runner.cleanup()

    asyncio.run(_run())
