"""Tests for secret redaction."""

from __future__ import annotations

from core.redact import fingerprint, looks_like_secret, mask_secret, redact_payload


def test_mask_secret_keeps_context_but_hides_value():
    secret = "AKIAIOSFODNN7EXAMPLE"
    masked = mask_secret(secret)

    assert masked != secret
    assert masked.startswith("AKIA")
    assert masked.endswith("MPLE")
    assert secret not in masked


def test_urls_and_paths_are_not_redacted():
    assert not looks_like_secret("https://example.com/path/to/resource")
    assert not looks_like_secret("/var/log/app.log")
    assert not looks_like_secret("short")


def test_opaque_high_entropy_strings_are_redacted():
    value = "x9K2mQ7bR4tY8vN1pL5sD6fH0jG3cW2z"
    assert looks_like_secret(value)
    assert mask_secret(value) != value
    assert fingerprint(value) == fingerprint(value)
    assert len(fingerprint(value)) == 12


def test_redact_payload_is_recursive():
    secret = "x9K2mQ7bR4tY8vN1pL5sD6fH0jG3cW2z"
    payload = {"secret": secret, "items": ["https://example.com", secret]}

    redacted = redact_payload(payload)

    assert redacted["secret"] != secret
    assert redacted["items"][0] == "https://example.com"
    assert redacted["items"][1] != secret
