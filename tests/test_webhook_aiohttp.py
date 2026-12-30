"""aiohttp.web webhook middleware, parse_paymos_webhook, streaming cap, anti-oracle, and RFC 9110 tests."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import aiohttp
from aiohttp import web
from multidict import CIMultiDict
import pytest

from aiohttp_paymos import (
    PAYMOS_WEBHOOK_IS_DUPLICATE_KEY,
    EventDeduplicator,
    WebhookError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    build_webhook_signature_header,
    extract_webhook_signature_header,
    get_paymos_webhook_event,
    is_valid_rfc9110_header_name,
    parse_paymos_webhook,
    parse_webhook_event,
    paymos_webhook_middleware,
    read_limited_request_body,
    sign_webhook_payload,
    verify_webhook_headers,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
    webhook_error_to_response,
)


def _sample_event_body(event_id: str = "evt_aio_1", occurred_at: int = 1700000000) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": occurred_at,
            "data": {"invoice_id": "inv_1", "status": "paid", "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _assert_problem_headers(resp: aiohttp.ClientResponse) -> None:
    assert resp.headers["Content-Type"] == "application/problem+json; charset=utf-8"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"


def test_webhook_rotation_tolerance_and_rfc9110_unit_checks() -> None:
    primary = "whsec_primary_secret_001"
    previous = "whsec_previous_secret_000"
    ts = 1700000000
    body = _sample_event_body()
    sig_prev = build_webhook_signature_header(previous, ts, body)
    sig_dual = build_webhook_signature_header(primary, ts, body, secondary_secret=previous)

    # Dual-secret rotation matches previous secret without short-circuiting
    res_prev = verify_webhook_signature_detailed(
        body, sig_prev, primary, previous_secret=previous, tolerance_seconds=300, now_seconds=ts + 120
    )
    assert res_prev.valid is True
    assert res_prev.matched_secret_index == 1
    assert res_prev.skew_seconds == 120

    # Tolerance 0 and 86400 explicitly allowed; 1s outside 0 or >86400 rejected
    assert verify_webhook_signature(body, sig_dual, primary, tolerance_seconds=0, now_seconds=ts) is True
    assert verify_webhook_signature(body, sig_dual, primary, tolerance_seconds=0, now_seconds=ts + 1) is False
    assert verify_webhook_signature(body, sig_dual, primary, tolerance_seconds=86400, now_seconds=ts + 86400) is True
    assert verify_webhook_signature_detailed(
        body, sig_dual, primary, tolerance_seconds=86401, now_seconds=ts
    ).reason == "invalid_tolerance"
    assert verify_webhook_signature_detailed(
        body, sig_dual, primary, tolerance_seconds=-1, now_seconds=ts
    ).reason == "invalid_tolerance"

    # t=0 rejected
    sig_hex = sign_webhook_payload(primary, ts, body)
    assert verify_webhook_signature_detailed(
        body, f"t=0,v1={sig_hex}", primary, now_seconds=ts
    ).reason == "malformed_header"

    # CIMultiDict duplicate & alias rejection
    dup_multi = CIMultiDict([("X-Webhook-Signature", sig_dual), ("x-webhook-signature", sig_dual)])
    assert verify_webhook_headers(body, dup_multi, primary, now_seconds=ts).reason == "duplicate_signature_header"

    alias_name = "X-" + "Paymos-Signature"
    assert verify_webhook_headers(body, {alias_name: sig_dual}, primary, now_seconds=ts).reason == "forbidden_header_alias"
    assert is_valid_rfc9110_header_name("X-Webhook-Signature") is True
    assert is_valid_rfc9110_header_name("Bad Header") is False
    assert extract_webhook_signature_header({"X-Webhook-Signature": sig_dual}) == sig_dual

    # Duplicate JSON keys & excessive nesting depth rejected
    dup_json = '{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
    dup_sig = build_webhook_signature_header(primary, ts, dup_json)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(dup_json, dup_sig, primary, now_seconds=ts)

    deep_json = (
        '{"event_id":"evt_d","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":'
        + '{"a":' * 35
        + "1"
        + "}" * 35
        + "}"
    )
    deep_sig = build_webhook_signature_header(primary, ts, deep_json)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(deep_json, deep_sig, primary, now_seconds=ts)


def test_aiohttp_webhook_middleware_headers_streaming_cap_and_path_hardening() -> None:
    async def _run() -> None:
        primary = "whsec_aio_primary_1"
        previous = "whsec_aio_previous_0"
        now = 1700000000
        dedup = EventDeduplicator(max_entries=100, ttl_seconds=60.0)

        async def webhook_handler(request: web.Request) -> web.Response:
            event = get_paymos_webhook_event(request)
            return web.json_response(
                {
                    "ok": True,
                    "event_id": event["event_id"],
                    "is_duplicate": bool(request.get(PAYMOS_WEBHOOK_IS_DUPLICATE_KEY, False)),
                }
            )

        async def health_handler(_request: web.Request) -> web.Response:
            return web.json_response({"status": "healthy"})

        app = web.Application(
            middlewares=[
                paymos_webhook_middleware(
                    secret=primary,
                    previous_secret=previous,
                    paths=("/webhooks/paymos",),
                    tolerance_seconds=300,
                    max_body_bytes=2048,
                    deduplicator=dedup,
                    now_provider=lambda: now,
                )
            ]
        )
        app.router.add_post("/webhooks/paymos", webhook_handler)
        app.router.add_get("/health", health_handler)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base = f"http://127.0.0.1:{port}"
            body = _sample_event_body("evt_mid_1", now)
            sig_primary = build_webhook_signature_header(primary, now, body)
            sig_prev = build_webhook_signature_header(previous, now, body)
            alias_hdr = "X-" + "Paymos-Signature"

            async with aiohttp.ClientSession() as session:
                # 1. Unprotected route passes through
                async with session.get(f"{base}/health") as r:
                    assert r.status == 200
                    assert (await r.json())["status"] == "healthy"

                # 2. Valid primary signature + deduplication on second delivery
                async with session.post(
                    f"{base}/webhooks/paymos",
                    data=body,
                    headers={"X-Webhook-Signature": sig_primary},
                ) as r:
                    assert r.status == 200
                    data = await r.json()
                    assert data == {"ok": True, "event_id": "evt_mid_1", "is_duplicate": False}

                async with session.post(
                    f"{base}/webhooks/paymos",
                    data=body,
                    headers={"X-Webhook-Signature": sig_prev},
                ) as r:
                    assert r.status == 200
                    data = await r.json()
                    assert data == {"ok": True, "event_id": "evt_mid_1", "is_duplicate": True}

                # 3. Non-POST method on protected path -> 405 RFC 9457 with Allow: POST
                async with session.get(f"{base}/webhooks/paymos") as r:
                    assert r.status == 405
                    _assert_problem_headers(r)
                    assert r.headers["Allow"] == "POST"
                    prob = await r.json()
                    assert prob["code"] == "method_not_allowed"

                # 4. Alias header rejected alone AND alongside valid X-Webhook-Signature
                for hdrs in (
                    [(alias_hdr, sig_primary)],
                    [("X-Webhook-Signature", sig_primary), (alias_hdr, sig_primary)],
                ):
                    async with session.post(f"{base}/webhooks/paymos", data=body, headers=hdrs) as r:
                        assert r.status == 401
                        _assert_problem_headers(r)
                        prob = await r.json()
                        assert prob["code"] == "invalid_signature"

                # 5. Duplicate X-Webhook-Signature headers sent over raw TCP rejected via request.headers.getall
                for second_sig in (sig_primary, "t=1700000000,v1=" + "0" * 64):
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    raw_req = (
                        f"POST /webhooks/paymos HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"X-Webhook-Signature: {sig_primary}\r\n"
                        f"x-webhook-signature: {second_sig}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + body
                    writer.write(raw_req)
                    await writer.drain()
                    raw_resp = await reader.read()
                    writer.close()
                    await writer.wait_closed()
                    head_bytes, _, body_bytes = raw_resp.partition(b"\r\n\r\n")
                    head_text = head_bytes.decode("latin1")
                    assert head_text.startswith("HTTP/1.1 401 ")
                    assert "application/problem+json; charset=utf-8" in head_text.lower()
                    assert "x-content-type-options: nosniff" in head_text.lower()
                    assert "cache-control: no-store" in head_text.lower()
                    prob = json.loads(body_bytes.decode("utf-8"))
                    assert prob["code"] == "invalid_signature"

                # 6. Oversized Content-Length -> 413 RFC 9457 BEFORE full buffering
                big_body = b"{" + (b" " * 4096) + b"}"
                big_sig = build_webhook_signature_header(primary, now, big_body)
                async with session.post(
                    f"{base}/webhooks/paymos",
                    data=big_body,
                    headers={"X-Webhook-Signature": big_sig},
                ) as r:
                    assert r.status == 413
                    _assert_problem_headers(r)
                    prob = await r.json()
                    assert prob["code"] == "payload_too_large"

                # 7. Oversized chunked stream (NO Content-Length) -> 413 RFC 9457 mid-stream (Connection: close)
                chunks_sent = 0

                async def _chunk_gen() -> Any:
                    nonlocal chunks_sent
                    for _ in range(100):
                        chunks_sent += 1
                        yield b"a" * 512
                        await asyncio.sleep(0.01)

                try:
                    async with session.post(
                        f"{base}/webhooks/paymos",
                        data=_chunk_gen(),
                        headers={"X-Webhook-Signature": sig_primary},
                    ) as r:
                        assert r.status == 413
                        _assert_problem_headers(r)
                        prob = await r.json()
                        assert prob["code"] == "payload_too_large"
                except aiohttp.ClientOSError:
                    # Expected on some platforms if peer closes TCP mid-upload right after 413
                    pass
                assert chunks_sent < 100

                # Direct streaming proof: read_limited_request_body halts immediately BEFORE full buffering
                pulled_chunks = 0

                class _FakeContent:
                    async def iter_chunked(self, _n: int) -> Any:
                        nonlocal pulled_chunks
                        for _ in range(1000):
                            pulled_chunks += 1
                            yield b"z" * 1024

                class _FakeRequest:
                    headers = CIMultiDict()
                    content = _FakeContent()

                with pytest.raises(WebhookPayloadTooLargeError):
                    await read_limited_request_body(_FakeRequest(), max_body_bytes=2048)  # type: ignore[arg-type]
                assert pulled_chunks == 3  # 1024 + 1024 ok, 3rd chunk (3072 > 2048) aborts immediately!

                # 8. Valid signature over malformed JSON -> 400 RFC 9457
                bad_json = b"{not-json"
                bad_json_sig = build_webhook_signature_header(primary, now, bad_json)
                async with session.post(
                    f"{base}/webhooks/paymos",
                    data=bad_json,
                    headers={"X-Webhook-Signature": bad_json_sig},
                ) as r:
                    assert r.status == 400
                    _assert_problem_headers(r)
                    prob = await r.json()
                    assert prob["code"] == "invalid_payload"

                # 9. Path normalization bypass attempts fail closed (both aiohttp client and raw TCP)
                for attack_path in (
                    "/webhooks/paymos/",
                    "/WEBHOOKS/PAYMOS",
                    "/webhooks/%70aymos",
                    "/webhooks/paymos;bypass=1",
                ):
                    async with session.post(f"{base}{attack_path}", data=body) as r:
                        assert r.status == 401
                        _assert_problem_headers(r)

                for raw_attack_path in ("/foo/../webhooks/paymos", "//webhooks/paymos"):
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    raw_req = (
                        f"POST {raw_attack_path} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + body
                    writer.write(raw_req)
                    await writer.drain()
                    raw_resp = await reader.read()
                    writer.close()
                    await writer.wait_closed()
                    head_text = raw_resp.partition(b"\r\n\r\n")[0].decode("latin1")
                    assert head_text.startswith("HTTP/1.1 401 ")
                    assert "application/problem+json; charset=utf-8" in head_text.lower()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_parse_paymos_webhook_handler_helper_and_zero_secret_presence_oracle() -> None:
    async def _run() -> None:
        now = 1700000000
        tenant_secrets: dict[str, str | None] = {
            "configured": "whsec_tenant_a_secret_99",
            "unconfigured": None,
            "blank": "",
        }

        async def direct_handler(request: web.Request) -> web.Response:
            tenant = request.match_info["tenant"]
            secret = tenant_secrets.get(tenant)
            try:
                event = await parse_paymos_webhook(
                    request,
                    secret=secret,
                    tolerance_seconds=300,
                    now_seconds=now,
                    max_body_bytes=4096,
                )
            except WebhookError as exc:
                return webhook_error_to_response(exc)
            return web.json_response({"event_id": event["event_id"]})

        app = web.Application()
        app.router.add_post("/direct/{tenant}", direct_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base = f"http://127.0.0.1:{port}"
            body = _sample_event_body("evt_direct_1", now)
            valid_sig = build_webhook_signature_header("whsec_tenant_a_secret_99", now, body)
            forged_sig = build_webhook_signature_header("whsec_wrong_secret_000", now, body)
            stale_sig = build_webhook_signature_header("whsec_tenant_a_secret_99", now - 600, body)

            async with aiohttp.ClientSession() as session:
                # Configured tenant accepts valid signature
                async with session.post(
                    f"{base}/direct/configured",
                    data=body,
                    headers={"X-Webhook-Signature": valid_sig},
                ) as r:
                    assert r.status == 200
                    assert (await r.json())["event_id"] == "evt_direct_1"

                # Zero secret-presence oracle: every auth failure across configured,
                # unconfigured, and blank tenants returns IDENTICAL 401 RFC 9457 body & headers!
                observed_bodies: set[bytes] = set()
                for tenant in ("configured", "unconfigured", "blank"):
                    for hdrs in (
                        {},
                        {"X-Webhook-Signature": forged_sig},
                        {"X-Webhook-Signature": stale_sig},
                        {"X-Webhook-Signature": "malformed"},
                        {"X-" + "Paymos-Signature": valid_sig},
                    ):
                        async with session.post(f"{base}/direct/{tenant}", data=body, headers=hdrs) as r:
                            assert r.status == 401
                            _assert_problem_headers(r)
                            raw_err = await r.read()
                            observed_bodies.add(raw_err)

                assert len(observed_bodies) == 1
                only_problem = json.loads(next(iter(observed_bodies)).decode("utf-8"))
                assert only_problem == {
                    "type": "https://paymos.io/docs/errors/codes#invalid_signature",
                    "title": "Unauthorized",
                    "status": 401,
                    "detail": "Webhook signature verification failed.",
                    "code": "invalid_signature",
                }
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_event_deduplicator_lru_ttl_and_validation() -> None:
    now = [100.0]
    dedup = EventDeduplicator(max_entries=2, ttl_seconds=10.0, clock=lambda: now[0])
    assert dedup.try_acquire("evt_1") is True
    assert dedup.try_acquire("evt_1") is False
    assert dedup.try_acquire("evt_2") is True
    assert dedup.try_acquire("evt_3") is True
    assert dedup.seen("evt_1") is False
    assert dedup.seen("evt_2") is True
    now[0] += 11.0
    assert dedup.seen("evt_2") is False
    assert dedup.try_acquire("evt_2") is True

    for bad_ttl in (float("inf"), float("-inf"), float("nan"), 0.0, -5.0, True):
        with pytest.raises(ValueError):
            EventDeduplicator(ttl_seconds=bad_ttl)  # type: ignore[arg-type]

    # Oversized direct parse raises WebhookPayloadTooLargeError
    secret = "whsec_cap_test"
    body = b"x" * 64
    sig = build_webhook_signature_header(secret, 1700000000, body)
    with pytest.raises(WebhookPayloadTooLargeError):
        parse_webhook_event(body, sig, secret, now_seconds=1700000000, max_body_bytes=32)


def test_webhook_middleware_unmarks_dedup_on_handler_500() -> None:
    async def _run() -> None:
        secret = "whsec_retry_unmark_secret"
        now = 1700000000
        dedup = EventDeduplicator(max_entries=100, ttl_seconds=60.0)
        attempts = 0

        async def flaky_handler(request: web.Request) -> web.Response:
            nonlocal attempts
            attempts += 1
            is_dup = bool(request.get(PAYMOS_WEBHOOK_IS_DUPLICATE_KEY, False))
            if attempts == 1:
                return web.Response(status=500, text="transient failure")
            return web.json_response({"attempt": attempts, "is_duplicate": is_dup})

        app = web.Application(
            middlewares=[
                paymos_webhook_middleware(
                    secret=secret,
                    paths=("/webhooks/flaky",),
                    deduplicator=dedup,
                    now_provider=lambda: now,
                )
            ]
        )
        app.router.add_post("/webhooks/flaky", flaky_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            url = f"http://127.0.0.1:{port}/webhooks/flaky"
            body = _sample_event_body("evt_flaky_1", now)
            sig = build_webhook_signature_header(secret, now, body)
            async with aiohttp.ClientSession() as session:
                async with session.post(url, data=body, headers={"X-Webhook-Signature": sig}) as r1:
                    assert r1.status == 500
                # Retry MUST NOT be treated as duplicate because 500 unmarked the event_id
                async with session.post(url, data=body, headers={"X-Webhook-Signature": sig}) as r2:
                    assert r2.status == 200
                    assert await r2.json() == {"attempt": 2, "is_duplicate": False}
                # Third delivery after 200 IS marked as duplicate
                async with session.post(url, data=body, headers={"X-Webhook-Signature": sig}) as r3:
                    assert r3.status == 200
                    assert await r3.json() == {"attempt": 3, "is_duplicate": True}
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_webhook_explicit_prefix_environment_parity_and_rotation() -> None:
    """R10-A5-07: Explicit whsec_live_/whsec_test_ matched secrets enforce strict boolean data.is_test before dedup."""

    async def _run() -> None:
        live_primary = "whsec_live_aio_primary_1"
        live_previous = "whsec_live_aio_previous_0"
        test_secret = "whsec_test_aio_sandbox_1"
        generic_secret = "whsec_generic_aio_legacy_1"
        now = 1700000000
        live_dedup = EventDeduplicator(max_entries=100, ttl_seconds=60.0)
        test_dedup = EventDeduplicator(max_entries=100, ttl_seconds=60.0)
        generic_dedup = EventDeduplicator(max_entries=100, ttl_seconds=60.0)
        handler_hits: list[str] = []

        def _make_body(event_id: str, data: dict[str, Any]) -> bytes:
            return json.dumps(
                {
                    "event_id": event_id,
                    "event_type": "invoice.paid",
                    "version": 1,
                    "occurred_at": now,
                    "data": data,
                },
                separators=(",", ":"),
            ).encode("utf-8")

        async def ok_handler(request: web.Request) -> web.Response:
            ev = get_paymos_webhook_event(request)
            handler_hits.append(ev["event_id"])
            return web.json_response(
                {
                    "ok": True,
                    "event_id": ev["event_id"],
                    "is_duplicate": bool(request.get(PAYMOS_WEBHOOK_IS_DUPLICATE_KEY, False)),
                }
            )

        app = web.Application(
            middlewares=[
                paymos_webhook_middleware(
                    secret=live_primary,
                    previous_secret=live_previous,
                    paths=("/webhooks/live",),
                    deduplicator=live_dedup,
                    now_provider=lambda: now,
                ),
                paymos_webhook_middleware(
                    secret=test_secret,
                    paths=("/webhooks/test",),
                    deduplicator=test_dedup,
                    now_provider=lambda: now,
                ),
                paymos_webhook_middleware(
                    secret=generic_secret,
                    previous_secret=live_previous,
                    paths=("/webhooks/mixed",),
                    deduplicator=generic_dedup,
                    now_provider=lambda: now,
                ),
            ]
        )
        app.router.add_post("/webhooks/live", ok_handler)
        app.router.add_post("/webhooks/test", ok_handler)
        app.router.add_post("/webhooks/mixed", ok_handler)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            base = f"http://127.0.0.1:{port}"

            async with aiohttp.ClientSession() as session:
                # 1. whsec_live_* rejects sandbox is_test=True with 403 environment_mismatch BEFORE dedup
                sb_body = _make_body("evt_live_nopollute", {"invoice_id": "inv_1", "is_test": True})
                for secret_used in (live_primary, live_previous):
                    sig = build_webhook_signature_header(secret_used, now, sb_body)
                    async with session.post(
                        f"{base}/webhooks/live",
                        data=sb_body,
                        headers={"X-Webhook-Signature": sig},
                    ) as r:
                        assert r.status == 403
                        _assert_problem_headers(r)
                        raw_err = await r.text()
                        assert secret_used not in raw_err
                        prob = json.loads(raw_err)
                        assert prob["code"] == "environment_mismatch"
                        assert prob["status"] == 403
                assert live_dedup.seen("evt_live_nopollute") is False
                assert handler_hits == []

                # 2. Same event_id with matching is_test=False succeeds as non-duplicate (primary & rotated previous)
                live_body = _make_body("evt_live_nopollute", {"invoice_id": "inv_1", "is_test": False})
                sig_live = build_webhook_signature_header(live_previous, now, live_body)
                async with session.post(
                    f"{base}/webhooks/live",
                    data=live_body,
                    headers={"X-Webhook-Signature": sig_live},
                ) as r:
                    assert r.status == 200
                    assert await r.json() == {
                        "ok": True,
                        "event_id": "evt_live_nopollute",
                        "is_duplicate": False,
                    }
                assert live_dedup.seen("evt_live_nopollute") is True

                # 3. whsec_test_* rejects is_test=False (403) and accepts is_test=True (200)
                prod_body = _make_body("evt_test_1", {"invoice_id": "inv_2", "is_test": False})
                async with session.post(
                    f"{base}/webhooks/test",
                    data=prod_body,
                    headers={"X-Webhook-Signature": build_webhook_signature_header(test_secret, now, prod_body)},
                ) as r:
                    assert r.status == 403
                    _assert_problem_headers(r)
                    assert (await r.json())["code"] == "environment_mismatch"
                assert test_dedup.seen("evt_test_1") is False

                test_ok_body = _make_body("evt_test_1", {"invoice_id": "inv_2", "is_test": True})
                async with session.post(
                    f"{base}/webhooks/test",
                    data=test_ok_body,
                    headers={"X-Webhook-Signature": build_webhook_signature_header(test_secret, now, test_ok_body)},
                ) as r:
                    assert r.status == 200
                    assert (await r.json())["is_duplicate"] is False

                # 4. Mixed rotation (generic primary + whsec_live_ previous):
                #    - signed by generic secret without is_test -> backwards compatible 200
                #    - signed by rotated whsec_live_ secret without is_test -> 403 environment_mismatch
                no_flag_body = _make_body("evt_mixed_1", {"invoice_id": "inv_3"})
                async with session.post(
                    f"{base}/webhooks/mixed",
                    data=no_flag_body,
                    headers={"X-Webhook-Signature": build_webhook_signature_header(live_previous, now, no_flag_body)},
                ) as r:
                    assert r.status == 403
                    _assert_problem_headers(r)
                    assert (await r.json())["code"] == "environment_mismatch"
                assert generic_dedup.seen("evt_mixed_1") is False

                async with session.post(
                    f"{base}/webhooks/mixed",
                    data=no_flag_body,
                    headers={"X-Webhook-Signature": build_webhook_signature_header(generic_secret, now, no_flag_body)},
                ) as r:
                    assert r.status == 200
                    assert (await r.json())["is_duplicate"] is False
        finally:
            await runner.cleanup()

    asyncio.run(_run())
