"""Tests for secret patterns and validators."""

from __future__ import annotations

from modules.osint.patterns import (
    SECRET_PATTERNS,
    _valid_aws_access_key,
    _valid_generic_secret,
    _valid_jwt,
    _valid_private_key,
    _valid_stripe_key,
)

VALID_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"


def test_every_pattern_has_a_named_secret_group() -> None:
    for pattern in SECRET_PATTERNS:
        assert "secret" in pattern.pattern.groupindex


def test_pattern_ids_are_unique() -> None:
    ids = [pattern.id for pattern in SECRET_PATTERNS]
    assert len(ids) == len(set(ids))


def test_jwt_validator_accepts_valid_header() -> None:
    assert _valid_jwt(VALID_JWT) is True


def test_jwt_validator_rejects_non_jwt() -> None:
    assert _valid_jwt("not-a-jwt") is False


def test_private_key_validator() -> None:
    assert _valid_private_key("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")
    assert _valid_private_key("not a key") is False


def test_aws_access_key_validator() -> None:
    assert _valid_aws_access_key("AKIA" + "A" * 16) is True
    assert _valid_aws_access_key("AKIA" + "a" * 16) is False
    assert _valid_aws_access_key("AKIA" + "A" * 15) is False
    assert _valid_aws_access_key("AKIA" + "!" * 16) is False


def test_stripe_key_validator() -> None:
    assert _valid_stripe_key("sk_live_" + "a" * 32) is True
    assert _valid_stripe_key("rk_test_" + "b" * 32) is True
    assert _valid_stripe_key("nope") is False


def test_generic_validator_rejects_placeholders_and_low_entropy() -> None:
    assert _valid_generic_secret("placeholder_value_here_123") is False
    assert _valid_generic_secret("aaaaaaaaaaaaaaaa") is False
    assert _valid_generic_secret("s3cr3t_passphrase_value_123") is True


def test_generic_pattern_matches_assignment_and_ignores_short_values() -> None:
    pattern = next(item for item in SECRET_PATTERNS if item.id == "generic_secret_assignment")
    match = pattern.pattern.search('password = "s3cr3t_passphrase_value_123"')
    assert match is not None
    assert match.group("secret") == "s3cr3t_passphrase_value_123"
    assert pattern.validate("short") is False


def test_generic_validator_is_applied() -> None:
    pattern = next(item for item in SECRET_PATTERNS if item.id == "generic_secret_assignment")
    assert pattern.validate("placeholder_value_here_123") is False
