"""Tests for wordlist loading and certificate-transparency parsing."""

from __future__ import annotations

import pytest

from modules.recon.ct import _names_from, extract_host, filter_in_scope, normalize_name
from modules.recon.wordlist import load_wordlist


def test_default_wordlist_has_at_least_fifty_unique_paths():
    paths = load_wordlist()

    assert len(paths) >= 50
    assert len(paths) == len(set(paths))
    assert all(path.startswith("/") for path in paths)


def test_custom_wordlist_normalizes_entries(tmp_path):
    wordlist = tmp_path / "custom.txt"
    wordlist.write_text("# comment\nenv\n.git/config\n\n/backup.zip?x=1\n", encoding="utf-8")

    assert load_wordlist(wordlist) == ["/.git/config", "/backup.zip", "/env"]


def test_normalize_name_removes_wildcard_and_trailing_dot():
    assert normalize_name("*.WWW.Example.com.") == "www.example.com"


def test_filter_in_scope_keeps_apex_first_and_caps():
    names = ["example.com", "a.example.com", "evil.com", "*.b.example.com", "EXAMPLE.com"]

    assert filter_in_scope(names, "example.com", 10) == [
        "example.com",
        "a.example.com",
        "b.example.com",
    ]
    assert filter_in_scope(names, "example.com", 2) == ["example.com", "a.example.com"]


def test_names_from_crt_sh_multi_line_values():
    payload = '[{"name_value": "a.example.com\\n*.b.example.com"}]'

    assert _names_from(payload, ("name_value",)) == ["a.example.com", "*.b.example.com"]


def test_names_from_certspotter_dns_names():
    payload = '[{"dns_names": ["x.example.com"]}]'

    assert _names_from(payload, ("dns_names",)) == ["x.example.com"]


def test_extract_host_from_domain_and_url():
    assert extract_host("example.com") == "example.com"
    assert extract_host("https://sub.example.com/path?q=1") == "sub.example.com"


@pytest.mark.asyncio
async def test_collect_subdomains_uses_first_successful_source(monkeypatch, fake_fetcher):
    import modules.recon.ct as ct

    monkeypatch.setattr(ct, "CRTSH_URL", "https://fake/crt.sh/")
    monkeypatch.setattr(ct, "CERTSPOTTER_URL", "https://fake/certspotter/")
    http = fake_fetcher(
        {
            "https://fake/crt.sh/?q=%25.example.com&output=json": (
                200,
                {},
                '[{"name_value": "example.com\\na.example.com\\n*.b.example.com"}]',
            )
        }
    )

    domains, errors = await ct.collect_subdomains(http, "example.com", 10)

    assert domains == ["example.com", "a.example.com", "b.example.com"]
    assert errors == []
