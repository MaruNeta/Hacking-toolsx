"""Tests for target normalization."""

from __future__ import annotations

import pytest

from modules.recon.target import parse_target


def test_parse_target_adds_https_for_domains():
    target = parse_target("example.com")

    assert target.scheme == "https"
    assert target.host == "example.com"
    assert target.base_url == "https://example.com/"


def test_parse_target_preserves_port_and_drops_path():
    target = parse_target("http://127.0.0.1:8080/some/path?x=1")

    assert target.scheme == "http"
    assert target.host == "127.0.0.1"
    assert target.base_url == "http://127.0.0.1:8080/"


def test_parse_target_rejects_invalid_values():
    with pytest.raises(ValueError):
        parse_target("ftp://example.com")
