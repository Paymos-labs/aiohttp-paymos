"""RFC 9457 ProblemDetails and strictly linear O(N) fail-closed secret redactor tests."""

from __future__ import annotations

import json
import time

import pytest

from aiohttp_paymos import (
    CHALLENGE_PARAM_NAMES,
    REDACTED,
    FieldError,
    build_problem_details,
    contains_lone_surrogate,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
    problem_to_aiohttp_response,
    redact_and_truncate,
    redact_secrets,
)


def test_problem_details_rfc9457_aiohttp_response_and_redaction() -> None:
    secret_live = "sk_live_" + "Alpha99!@#$"
    pd_obj = build_problem_details(
        400,
        "validation_failed",
        f"Rejected credential {secret_live}",
        field="amount",
        errors=(FieldError(code="field_required", field="address", message="Address required."),),
        secrets=(secret_live,),
    )
    body, status, headers = pd_obj.to_http_response(
        extra_headers={
            "X-Request-Id": "req-123",
            "Authorization": "HMAC-SHA256 pk_test_k:sig",
            "Content-Type": "text/html",
        }
    )
    assert status == 400
    assert headers["Content-Type"] == "application/problem+json; charset=utf-8"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Request-Id"] == "req-123"
    assert "Authorization" not in headers
    assert secret_live not in body
    assert REDACTED in body

    web_resp = problem_to_aiohttp_response(pd_obj, extra_headers={"X-Request-Id": "req-123"})
    assert web_resp.status == 400
    assert web_resp.headers["Content-Type"] == "application/problem+json; charset=utf-8"
    assert web_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert web_resp.headers["Cache-Control"] == "no-store"
    assert web_resp.body is not None
    parsed_dict = json.loads(bytes(web_resp.body).decode("utf-8"))
    assert parsed_dict["type"] == "https://paymos.io/docs/errors/codes#validation_failed"
    assert parsed_dict["detail"].endswith(REDACTED)
    assert parsed_dict["field"] == "amount"
    assert len(parsed_dict["errors"]) == 1

    # Raw HTML/text errors must fall back cleanly without leaking raw upstream body
    fallback = parse_problem_details_or_fallback(
        502,
        f"<html><body>Upstream leaked {secret_live}</body></html>",
        secrets=(secret_live,),
    )
    assert fallback.status == 502
    assert secret_live not in fallback.detail
    assert "<html>" not in fallback.detail
    assert fallback.code == "bad_gateway"

    # Untrusted type URI rejected by strict parser
    bad_type = json.dumps(
        {
            "type": "https://evil.example.com/err",
            "title": "Bad Request",
            "status": 400,
            "detail": "Nope",
        }
    )
    assert parse_problem_details(bad_type, expected_status=400) is None
    assert problem_response_headers()["Cache-Control"] == "no-store"


def test_redactor_pass0_blinding_escapes_braced_unicode_and_symbols() -> None:
    sym_secret = "sk_test_s3cr3t!@#$^*"
    live_secret = "sk_live_" + "X9y8Z7w6"
    wh_secret = "whsec_rotate_secret_99"
    v1_hex = "a" * 64

    out = redact_secrets(f"leak={sym_secret} and {live_secret} and {wh_secret} v1={v1_hex}")
    assert sym_secret not in out
    assert live_secret not in out
    assert wh_secret not in out
    assert v1_hex not in out
    assert out.count(REDACTED) == 4

    # Pass-0 blinding defeat: percent-encoded, \uXXXX, double-escaped, \xXX, unbounded \u{000...HEX}
    assert "hidden99" not in redact_secrets("err: sk%5Ftest%5Fhidden99")
    assert "json_secret" not in redact_secrets(r"err: \u0073k_test_json_secret")
    assert "double_secret" not in redact_secrets(r"err: \\u0073k_test_double_secret")
    assert "hex_secret" not in redact_secrets(r"err: \x73k_test_hex_secret")
    braced_many_zeros = r"err: \u{" + ("0" * 50) + r"73}k_test_braced_secret"
    assert "braced_secret" not in redact_secrets(braced_many_zeros)

    # >6 passes of nested escape evasion fails closed to [REDACTED]
    nested_7 = "%25" + "25" * 6 + "73k_test_deep"
    assert redact_secrets(nested_7) == REDACTED

    # Literal %XX inside secrets vs encoded delimiter %26 (&)
    for pct_secret in (
        "sk_test_100%cafe_secret",
        "sk_test_100%dead_secret",
        "sk_test_100%25cafe_secret",
    ):
        red = redact_secrets(f"err={pct_secret} ok")
        assert red == f"err={REDACTED} ok"
        assert "secret" not in red
    assert redact_secrets("url?k=sk_test_abc123%26next=1") == f"url?k={REDACTED}%26next=1"

    # Underscore-preceded secrets & webhook_v1=<64-hex>
    assert redact_secrets("my_sk_test_abc123") == f"my_{REDACTED}"
    assert redact_secrets("foo_whsec_secret99") == f"foo_{REDACTED}"
    hex64 = "b" * 64
    assert redact_secrets(f"webhook_v1={hex64}") == f"webhook_v1={REDACTED}"

    # Truncated and mismatched-quote v1= signatures
    trunc_hex = "f" * 64
    mismatch_hex = "9" * 64
    assert redact_secrets('v1="' + trunc_hex) == f'v1="{REDACTED}'
    assert redact_secrets('v1="' + mismatch_hex + "'") == f'v1="{REDACTED}\''

    # Masked placeholders preserved
    assert redact_secrets("Using key pk_test_****") == "Using key pk_test_****"


def test_redactor_auth_schemes_quoted_json_base64_and_rfc9110_challenges() -> None:
    assert {"realm", "charset", "error", "error_description", "error_uri", "scope"} <= CHALLENGE_PARAM_NAMES

    # Prose safety preserved
    for prose in (
        "Token expired",
        "Token revoked",
        "Token refreshed",
        "Token format",
        "Token type",
        "Token prefix",
        "Token length",
        "Token status",
        "Basic authentication",
        "Bearer credentials",
    ):
        assert redact_secrets(prose) == prose

    # Adjacent/mixed schemes & colon-separated HMAC-SHA256
    assert redact_secrets("Token secretToken9988") == f"Token {REDACTED}"
    assert redact_secrets("Bear" + "er Token secretToken9988") == f"Bearer Token {REDACTED}"
    assert redact_secrets("Bas" + "ic Token dXNlcjpwYXNzMTIz") == f"Basic Token {REDACTED}"
    colon_hmac = "HMAC-SHA256:pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert redact_secrets(colon_hmac) == f"HMAC-SHA256:{REDACTED}"

    # Quoted creds & rejected Basic quoted run resuming at inner_start
    jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123"
    b64 = "dXNlcjpwYXNzMTIz"
    tok = "my_secret_token_999"
    hmac_cred = "pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    for raw, expected, needle in [
        ("Bear" + f'er "{jwt}"', f'Bearer "{REDACTED}"', jwt),
        ("Bear" + f"er '{jwt}'", f"Bearer '{REDACTED}'", jwt),
        ("Bear" + f'er \\"{jwt}\\"', f'Bearer \\"{REDACTED}\\"', jwt),
        ("Bas" + f'ic "{b64}"', f'Basic "{REDACTED}"', b64),
        (f'Token "{tok}"', f'Token "{REDACTED}"', tok),
        (f'HMAC-SHA256 "{hmac_cred}"', f'HMAC-SHA256 "{REDACTED}"', "AS+pbf8"),
    ]:
        out = redact_secrets(raw)
        assert needle not in out
        assert out == expected
        assert redact_secrets(out) == expected

    nested = "Bas" + 'ic "foo!+Bear' + f'er+{jwt}"'
    nested_out = redact_secrets(nested)
    assert jwt not in nested_out
    assert REDACTED in nested_out

    # Base64 '=' / '==' in JSON MUST be redacted (including names matching challenge params & \u003d!)
    json_b64_cases = [
        ('{"Auth' + 'orization":"Bas' + 'ic dXNlcg=="}', "dXNlcg=="),
        ('{"Auth' + 'orization":"Bas' + r'ic dXNlcg\u003d\u003d"}', "dXNlcg"),
        ('{"Auth' + 'orization":"Bas' + 'ic realm="}', "realm="),
        ('{"Auth' + 'orization":"Bas' + 'ic charset=","k":1}', "charset="),
        ("Bas" + "ic charset=", "charset="),
        ("Bas" + "ic realm==", "realm=="),
    ]
    for raw, secret_tok in json_b64_cases:
        out = redact_secrets(raw)
        assert secret_tok not in out, f"Failed to redact {raw!r} -> {out!r}"
        assert REDACTED in out

    # Legitimate RFC 9110 WWW-Authenticate challenges preserved
    for challenge in (
        'Basic realm="Paymos"',
        'Basic realm="Paymos", charset="UTF-8"',
        'Bearer error="invalid_token"',
        'Bearer realm="api", error="invalid_token", error_description="Token expired", scope="read"',
        '{"WWW-Authenticate":"Basic realm=\\"Paymos\\""}',
    ):
        assert redact_secrets(challenge) == challenge


def test_redactor_strict_linear_time_and_surrogate_safe_truncation() -> None:
    # Adversarial O(N) checks
    for adv in (
        ("Basic+foo!+" * 8000) + '="',
        "Basic+realm=" * 8000,
        ("Token+" * 8000) + "!",
        ("Basic+foo+" * 12000) + "!",
    ):
        t0 = time.perf_counter()
        _ = redact_secrets(adv)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.0, f"Redactor exceeded linear budget ({elapsed:.3f}s)"

    # Surrogate-safe truncation and non-splitting of [REDACTED]
    sym_secret = "sk_test_s3cr3t!@#"
    truncated = redact_and_truncate(f"prefix {sym_secret} suffix", 14)
    assert len(truncated) <= 14
    assert "[REDAC" not in truncated or REDACTED in truncated
    assert sym_secret not in truncated

    with_surrogates = f"hi \ud800\udfff {sym_secret} \ud83d end"
    safe_trunc = redact_and_truncate(with_surrogates, 30)
    assert contains_lone_surrogate(safe_trunc) is False
    assert sym_secret not in safe_trunc
    safe_trunc.encode("utf-8")

    # Emoji / supplementary plane scalar truncation never produces surrogates
    emoji_text = "ok \U0001f680\U0001f680\U0001f680\U0001f680"
    emoji_trunc = redact_and_truncate(emoji_text, 7)
    assert len(emoji_trunc) <= 7
    assert contains_lone_surrogate(emoji_trunc) is False
    emoji_trunc.encode("utf-8")

    with pytest.raises(ValueError):
        redact_and_truncate("hello", 10, ellipsis="\ud800")
