"""Signing, route-vs-role/env enforcement, API origin locking, Checkout URL allowlist, and catalog tests."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from aiohttp_paymos import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    CRYPTO_MINOR_UNITS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FEE_ON_REQUEST_MIN_PERCENT,
    FEE_STANDARD_PERCENT,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WEBHOOK_EVENTS,
    WITHDRAWAL_COMMISSION_PERCENT,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
    KeyEnvironment,
    KeyRole,
    asset_kind,
    build_hosted_checkout_url,
    canonicalize_query,
    classify_api_key,
    currency_minor_units,
    invoice_status_category,
    is_crypto_currency,
    is_deposit_network,
    is_fiat_currency,
    is_gold_backed_asset,
    is_invoice_status,
    is_payment_channel_network,
    is_stablecoin,
    is_supported_currency,
    is_unsigned_route,
    is_valid_hosted_checkout_url,
    is_webhook_event,
    is_withdrawal_network,
    sign_request,
    validate_api_base_url,
    validate_api_path,
    validate_credential_pair,
    validate_hosted_checkout_url,
)


def test_credential_classification_and_widget_key_rejection() -> None:
    pk_live = classify_api_key("pk_live_abc123")
    assert pk_live.role == KeyRole.PAYMENT
    assert pk_live.environment == KeyEnvironment.LIVE
    assert pk_live.masked_key == "pk_live_****"

    rk_test = classify_api_key("rk_test_xyz999")
    assert rk_test.role == KeyRole.PAYOUT
    assert rk_test.environment == KeyEnvironment.SANDBOX

    for bad_key in [
        "wgt_live_public",
        "WGT_TEST_123",
        "PK_LIVE_UPPER",
        "pk_live_has:colon",
        "pk_live_has space",
        "pk_live_ctrl\n",
        "sk_test_not_key",
        "",
    ]:
        with pytest.raises(ValueError):
            classify_api_key(bad_key)

    # Environment mismatch between key and secret rejected
    with pytest.raises(ValueError):
        validate_credential_pair("pk_live_abc", "sk_test_abc")
    with pytest.raises(ValueError):
        validate_credential_pair("rk_test_abc", "sk_live_abc")


def test_route_vs_role_and_env_enforcement_raw_and_multi_pass() -> None:
    # /v1/time* must NEVER be signed (raw, uppercase, trailing slash, subroute, up to 6 percent passes)
    for time_path in [
        "/v1/time",
        "/V1/TIME",
        "/v1/time/",
        "/v1/time/sync",
        "/v1/%74ime",
        "/v1/%2574ime",
        "/v1/%252574ime",
        "/v1/%252525252574ime",
    ]:
        assert is_unsigned_route(time_path) is True
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", time_path)

    # Matrix parameters ';' and encoded '%3B' / '%253B' MUST be rejected
    for matrix_path in [
        "/v1/time;foo=1",
        "/v1/balances;bypass=1",
        "/v1/invoices;a=b/inv_1",
        "/v1/balances%3Bfoo=1",
        "/v1/balances%253Bfoo=1",
        "/v1/balances%253bfoo=1",
    ]:
        with pytest.raises(ValueError):
            validate_api_path(matrix_path)
        with pytest.raises(ValueError):
            sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", matrix_path)

    # >6 passes of nested percent-encoding MUST be rejected
    deep_encoded = "/v1/%25" + "25" * 6 + "74ime"
    with pytest.raises(ValueError, match="excessive nested"):
        validate_api_path(deep_encoded)

    # Payout routes require rk_*
    for payout_path in [
        "/v1/balances",
        "/V1/BALANCES",
        "/v1/%62alances",
        "/v1/withdrawals",
        "/v1/withdrawals/wdr_1",
        "/v1/sandbox/withdrawals/wdr_1/simulate-completion",
    ]:
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", payout_path)
        signed = sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", payout_path)
        assert signed.authorization.startswith("HMAC-SHA256 rk_test_k:")
        assert "[REDACTED]" in repr(signed)
        assert "sk_test_s" not in repr(signed)

    # Payment routes require pk_*
    for payment_path in [
        "/v1/invoices",
        "/v1/%69nvoices",
        "/v1/payment-channels",
        "/v1/payment-channel-deposits",
        "/v1/refunds",
        "/v1/sandbox/invoices/inv_1/simulate-payment",
        "/v1/sandbox/payment-channels/pch_1/simulate-deposit",
        "/v1/sandbox/refunds/wdr_1/simulate",
    ]:
        with pytest.raises(ValueError):
            sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", payment_path)
        signed = sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", payment_path)
        assert signed.authorization.startswith("HMAC-SHA256 pk_test_k:")

    # Sandbox routes reject live keys
    with pytest.raises(ValueError):
        sign_request("pk_live_k", "sk_live_s", 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment")
    with pytest.raises(ValueError):
        sign_request("rk_live_k", "sk_live_s", 1700000000, "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion")

    # Literal '%' in query values encoded cleanly, encoded credentials rejected
    assert canonicalize_query({"external_order_id": "SAVE20%OFF"}) == "?external_order_id=SAVE20%25OFF"
    with pytest.raises(ValueError):
        canonicalize_query({"external_order_id": "%70k_test_secret"})


def test_api_base_url_locking_ipv4_localhost_and_ipv6() -> None:
    assert validate_api_base_url("https://api.paymos.io") == API_BASE_URL
    assert validate_api_base_url("https://api.paymos.io/") == API_BASE_URL

    # Loopback (including IPv6 [::1]) and all other hosts MUST fail when allow_insecure_loopback=False
    for bad in [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
        "https://evil.example.com",
        "https://API.PAYMOS.IO",
        "https://api.paymos.io:443",
        "https://user@api.paymos.io",
        "https://api.paymos.io?x=1",
        "https://api.paymos.io;x=1",
        "http://api.paymos.io",
    ]:
        with pytest.raises(ValueError):
            validate_api_base_url(bad, allow_insecure_loopback=False)

    # Loopback allowed ONLY with explicit allow_insecure_loopback=True
    assert validate_api_base_url("http://127.0.0.1:8080", allow_insecure_loopback=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:9000/", allow_insecure_loopback=True) == "http://localhost:9000"
    assert validate_api_base_url("http://[::1]:7000", allow_insecure_loopback=True) == "http://[::1]:7000"
    assert validate_api_base_url("http://[::1]:7000/", allow_insecure_loopback=True) == "http://[::1]:7000"

    # Non-loopback, invalid ports, and IPv6 non-loopback STILL rejected even with allow_insecure_loopback=True
    for still_bad in [
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://[::1]:0",
        "http://[::1]:65536",
        "http://[::2]:8080",
        "http://0.0.0.0:8080",
        "https://evil.example.com",
        "http://127.0.0.1",
        "http://[::1]",
    ]:
        with pytest.raises(ValueError):
            validate_api_base_url(still_bad, allow_insecure_loopback=True)

    # Non-bool allow_insecure_loopback rejected (prevents truthy string "false" footguns)
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_insecure_loopback="false")  # type: ignore[arg-type]


def test_hosted_checkout_url_strict_allowlist() -> None:
    assert validate_hosted_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX")
    assert validate_hosted_checkout_url("https://pay.paymos.io/i/inv_prod_1")
    assert build_hosted_checkout_url("inv_abc123") == "https://checkout.paymos.io/invoice/inv_abc123"
    assert build_hosted_checkout_url("inv_abc123", short=True) == "https://pay.paymos.io/i/inv_abc123"

    rejected_urls = [
        "http://checkout.paymos.io/invoice/inv_1",
        "HTTPS://checkout.paymos.io/invoice/inv_1",
        "https://Checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io./invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?next=evil",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io/invoice/inv%2F1",
        "https://checkout.paymos.io/invoice/..",
        "https://checkout.paymos.io/invoice/inv_1\\evil",
        "https://checkout.paymos.io/invoice/inv_1\n",
        "https://checkout.paymos.io/invoice/inv_\u00e9",
        "https://checkout.paymos.io/invoice/pk_12345",
        "https://checkout.paymos.io/invoice/rk_12345",
        "https://checkout.paymos.io/invoice/sk_12345",
        "https://checkout.paymos.io/invoice/rs_12345",
        "https://checkout.paymos.io/invoice/whsec_12345",
        "https://checkout.paymos.io/invoice/wgt_12345",
        "https://checkout.paymos.io/invoice/",
        "https://checkout.paymos.io/invoice/" + "a" * 129,
        "https://evil.example.com/invoice/inv_1",
        "https://" + "paymos.io/i/inv_1",
    ]
    for url in rejected_urls:
        assert is_valid_hosted_checkout_url(url) is False, f"Should reject {url!r}"


def test_canonical_catalog_constants_and_predicates() -> None:
    assert USER_AGENT.startswith("paymos-aiohttp/")
    assert FEE_STANDARD_PERCENT == "1.0"
    assert FEE_ON_REQUEST_MIN_PERCENT == "0.3"
    assert WITHDRAWAL_COMMISSION_PERCENT == "0"

    # Strict separation: 4 stablecoins (2dp) vs gold-backed XAUT (6dp)
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert CRYPTO_CURRENCIES == ("USDT", "USDC", "USD1", "DAI", "XAUT")
    for sc in STABLECOINS:
        assert is_stablecoin(sc) is True
        assert is_gold_backed_asset(sc) is False
        assert asset_kind(sc) == "stablecoin"
        assert CRYPTO_MINOR_UNITS[sc] == 2
        assert currency_minor_units(sc) == 2
    gold_asset = GOLD_BACKED_ASSETS[0]
    assert gold_asset == "XAUT"
    assert is_stablecoin(gold_asset) is False
    assert is_gold_backed_asset(gold_asset) is True
    assert is_crypto_currency(gold_asset) is True
    assert asset_kind(gold_asset) == "gold_backed"
    assert CRYPTO_MINOR_UNITS[gold_asset] == 6
    assert currency_minor_units(gold_asset) == 6

    # 13 deposit networks vs 11 withdrawal/channel networks (NEAR and SUI deposit-only)
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in ("NEAR", "SUI"):
        assert is_deposit_network(net) is True
        assert is_withdrawal_network(net) is False
        assert is_payment_channel_network(net) is False
    for net in WITHDRAWAL_NETWORKS:
        assert is_deposit_network(net) is True
        assert is_withdrawal_network(net) is True
        assert is_payment_channel_network(net) is True

    # 45 ISO 4217 fiats: 4x 0dp, 2x 3dp, 39x 2dp
    assert len(FIAT_CURRENCIES) == 45
    assert len(SUPPORTED_CURRENCIES) == 50
    zero_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 0}
    three_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 3}
    two_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 2}
    assert zero_dp == {"JPY", "KRW", "VND", "CLP"}
    assert three_dp == {"BHD", "KWD"}
    assert len(two_dp) == 39
    assert is_fiat_currency("USD") is True
    assert is_supported_currency("KWD") is True
    assert currency_minor_units("JPY") == 0
    assert currency_minor_units("KWD") == 3
    assert currency_minor_units("USD") == 2

    # 9 InvoiceStatus and 18 Webhook events
    assert len(INVOICE_STATUSES) == 9
    assert len(list(InvoiceStatus)) == 9
    assert is_invoice_status("paid_over") is True
    assert invoice_status_category("paid") == "settled"
    assert invoice_status_category("awaiting_client") == "open"
    assert invoice_status_category("expired") == "failed"

    assert len(WEBHOOK_EVENTS) == 18
    assert is_webhook_event("invoice.paid") is True
    assert is_webhook_event("payment_channel.deposit.confirmed") is True
    assert is_webhook_event("withdrawal.completed") is True
    assert is_webhook_event("unknown.event") is False


def test_pyproject_metadata_python310_safe() -> None:
    pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
    raw = pyproject_path.read_text(encoding="utf-8")
    if sys.version_info >= (3, 11):
        import tomllib

        data = tomllib.loads(raw)
        assert data["project"]["name"] == "aiohttp-paymos"
        assert re.fullmatch(r"\d+\.\d+\.\d+", data["project"]["version"])
        assert data["project"]["requires-python"] == ">=3.10"
        assert data["project"]["dependencies"] == ["aiohttp>=3.9,<4"]
    else:
        assert 'name = "aiohttp-paymos"' in raw
        assert re.search(r'version = "\d+\.\d+\.\d+"', raw)
        assert 'requires-python = ">=3.10"' in raw
        assert '"aiohttp>=3.9,<4"' in raw
