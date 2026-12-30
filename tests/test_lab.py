"""Tests for the local AppSec lab insecure/secure modes."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from core.cli import app

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from lab.app import create_app  # noqa: E402
from lab.security import validate_bind_target  # noqa: E402

ALICE = {"X-API-Key": "demo-alice-key"}
BOB = {"X-API-Key": "demo-bob-key"}
ADMIN = {"X-API-Key": "demo-admin-key"}


def test_insecure_reflected_xss() -> None:
    client = TestClient(create_app("insecure"))
    response = client.get("/search", params={"q": "<script>alert(1)</script>"})

    assert response.status_code == 200
    assert "<script>alert(1)</script>" in response.text


def test_secure_escapes_reflected_xss() -> None:
    client = TestClient(create_app("secure"))
    response = client.get("/search", params={"q": "<script>alert(1)</script>"})

    assert response.status_code == 200
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text


def test_insecure_idor_and_missing_admin_auth() -> None:
    client = TestClient(create_app("insecure"))

    account = client.get("/account/2")
    assert account.status_code == 200
    assert "bob@example.test" in account.text
    assert client.get("/admin").status_code == 200


def test_secure_requires_api_key() -> None:
    client = TestClient(create_app("secure"))

    assert client.get("/account/1").status_code == 401
    assert client.get("/admin").status_code == 401
    assert client.get("/account/1", headers={"X-API-Key": "wrong"}).status_code == 401


def test_secure_enforces_ownership_and_admin_role() -> None:
    client = TestClient(create_app("secure"))

    own = client.get("/account/1", headers=ALICE)
    assert own.status_code == 200
    assert "alice@example.test" in own.text

    assert client.get("/account/2", headers=ALICE).status_code == 404
    assert client.get("/account/999", headers=ALICE).status_code == 404
    assert client.get("/admin", headers=ALICE).status_code == 403
    assert client.get("/admin", headers=BOB).status_code == 403

    admin_page = client.get("/admin", headers=ADMIN)
    assert admin_page.status_code == 200
    assert "Admin" in admin_page.text


def test_health_and_index_modes() -> None:
    insecure = TestClient(create_app("insecure"))
    secure = TestClient(create_app("secure"))

    assert insecure.get("/health").json() == {"status": "ok", "mode": "insecure"}
    assert secure.get("/health").json() == {"status": "ok", "mode": "secure"}
    assert "INSECURE MODE" in insecure.get("/").text
    assert "SECURE MODE" in secure.get("/").text


def test_invalid_mode_is_rejected() -> None:
    with pytest.raises(ValueError):
        create_app("trolly")


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost", "localhost.localdomain"])
def test_loopback_hosts_are_allowed(host: str) -> None:
    validate_bind_target(host, False)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.com"])
def test_nonloopback_hosts_are_blocked(host: str) -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        validate_bind_target(host, False)


def test_nonloopback_allowed_only_with_explicit_flag() -> None:
    validate_bind_target("0.0.0.0", True)


def test_cli_lab_help() -> None:
    result = CliRunner().invoke(app, ["lab", "run", "--help"])

    assert result.exit_code == 0
    assert "127.0.0.1" in result.output


def test_cli_lab_rejects_nonlocal_bind() -> None:
    result = CliRunner().invoke(app, ["lab", "run", "--host", "0.0.0.0"])

    assert result.exit_code == 2
    assert "non-loopback" in result.output


def test_cli_lab_rejects_conflicting_modes() -> None:
    result = CliRunner().invoke(app, ["lab", "run", "--secure", "--insecure"])

    assert result.exit_code == 2
    assert "one of --secure/--insecure" in result.output
