"""Tests for ``GET /api/v1/me`` (WS4: real operator session).

``/me`` reports *how the current request authenticated* rather than a user
record -- Greywatch has no user store. It reads the trust path the boundary
resolved (``request.state.auth_method``):

  * ``"loopback"`` -- no ``GREYWATCH_API_TOKEN``; the caller is the local /
    trusted host (Starlette's TestClient advertises the sentinel peer
    ``"testclient"``, which ``_is_loopback_host`` treats as local).
  * ``"token"`` -- the request carried valid shared-token credentials.

The operator name/email are configuration (``GREYWATCH_OPERATOR_NAME``,
``GREYWATCH_OPERATOR_EMAIL``), never an authenticated identity. Because the
backend cannot tell a Caddy basic-auth session from a direct token client (Caddy
injects the same token), a Caddy-fronted session reports ``"token"``.

These tests are hermetic: the database is a per-test temp file via the conftest
autouse guard, and env vars are set via ``monkeypatch``.
"""

import pytest

from backend.app import main

ME_PATH = "/api/v1/me"
TOKEN = "operator-session-secret-123"


@pytest.fixture
def _local_env(monkeypatch):
    """Default local deployment: no token, no operator label configured."""
    monkeypatch.delenv("GREYWATCH_API_TOKEN", raising=False)
    monkeypatch.setenv("GREYWATCH_API_LOOPBACK_ONLY", "1")
    monkeypatch.delenv("GREYWATCH_OPERATOR_NAME", raising=False)
    monkeypatch.delenv("GREYWATCH_OPERATOR_EMAIL", raising=False)
    yield


@pytest.fixture
def _token_env(monkeypatch):
    """Network-exposed deployment: a shared-secret token is configured."""
    monkeypatch.setenv("GREYWATCH_API_TOKEN", TOKEN)
    monkeypatch.setenv("GREYWATCH_API_LOOPBACK_ONLY", "1")
    yield


# --------------------------------------------------------------------------- #
# The method reflects the real trust path
# --------------------------------------------------------------------------- #


def test_loopback_reports_loopback(api_client, _local_env):
    """No token + local peer -> the session method is ``loopback``."""
    resp = api_client.get(ME_PATH)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["method"] == "loopback"
    assert body["authenticated"] is True
    # Default operator label; no email configured -> JSON null.
    assert body["operator"] == {"name": "Operator", "email": None}


def test_token_reports_token(api_client, _token_env):
    """A valid shared-token request -> the session method is ``token``.

    This also documents the Caddy caveat: a basic-auth session behind Caddy
    reaches the backend with the injected token, so it is reported the same way.
    """
    resp = api_client.get(ME_PATH, headers={"Authorization": f"Bearer {TOKEN}"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["method"] == "token"
    assert body["authenticated"] is True


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Greywatch-Token": TOKEN},  # proxy-injected shape (Caddy)
        {"X-API-Key": TOKEN},  # legacy shape
    ],
)
def test_token_reports_token_alternate_header_shapes(api_client, _token_env, headers):
    """Every accepted token shape resolves to ``token``."""
    resp = api_client.get(ME_PATH, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["method"] == "token"


# --------------------------------------------------------------------------- #
# Operator identity comes from the environment
# --------------------------------------------------------------------------- #


def test_operator_name_and_email_from_env(api_client, _local_env, monkeypatch):
    """``GREYWATCH_OPERATOR_NAME`` / ``_EMAIL`` are reflected verbatim."""
    monkeypatch.setenv("GREYWATCH_OPERATOR_NAME", "Ada Lovelace")
    monkeypatch.setenv("GREYWATCH_OPERATOR_EMAIL", "ada@example.com")
    body = api_client.get(ME_PATH).json()
    assert body["operator"]["name"] == "Ada Lovelace"
    assert body["operator"]["email"] == "ada@example.com"


def test_blank_operator_name_falls_back_to_default(api_client, _local_env, monkeypatch):
    """An empty/whitespace name still yields the ``"Operator"`` default."""
    monkeypatch.setenv("GREYWATCH_OPERATOR_NAME", "   ")
    body = api_client.get(ME_PATH).json()
    assert body["operator"]["name"] == "Operator"


def test_operator_name_available_in_token_mode(api_client, _token_env, monkeypatch):
    """The identity label is reported in token mode too."""
    monkeypatch.setenv("GREYWATCH_OPERATOR_NAME", "Blue Team")
    body = api_client.get(
        ME_PATH, headers={"Authorization": f"Bearer {TOKEN}"}
    ).json()
    assert body["method"] == "token"
    assert body["operator"]["name"] == "Blue Team"


# --------------------------------------------------------------------------- #
# /me is gated exactly like every other non-public endpoint (behavior unchanged)
# --------------------------------------------------------------------------- #


def test_unauthenticated_remote_peer_still_forbidden(api_client, _local_env, monkeypatch):
    """No token + a non-loopback peer -> the existing 403 (gate unchanged)."""
    monkeypatch.setattr(main, "_is_loopback_host", lambda host: False)
    resp = api_client.get(ME_PATH)
    assert resp.status_code == 403, resp.text
    assert "local host" in resp.json()["detail"]


def test_token_mode_missing_token_still_unauthorized(api_client, _token_env):
    """Token mode + no credential -> the existing 401 (gate unchanged)."""
    resp = api_client.get(ME_PATH)
    assert resp.status_code == 401, resp.text
    assert resp.headers.get("WWW-Authenticate") == "Bearer"


def test_token_mode_invalid_token_still_unauthorized(api_client, _token_env):
    """Token mode + a wrong credential -> 401, and no /me body is leaked."""
    resp = api_client.get(ME_PATH, headers={"Authorization": "Bearer wrong-token"})
    assert resp.status_code == 401, resp.text
