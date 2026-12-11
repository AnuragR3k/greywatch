"""SSRF protection and at-rest secret encryption for webhook targets.

Regression tests for the review finding that ``webhook.url`` was accepted
without any destination checks, so a target such as
``http://127.0.0.1:2019/load`` could reach Caddy's admin API.
"""

from __future__ import annotations

import sqlite3

import pytest

from backend.app import egress, notify, secret_box
from backend.app.migration_state import ensure_database_file_exists
from backend.app.migrations.runner import migrate


@pytest.fixture(autouse=True)
def _clear_egress_flags(monkeypatch):
    monkeypatch.delenv("GREYWATCH_NOTIFY_ALLOW_HTTP", raising=False)
    monkeypatch.delenv("GREYWATCH_NOTIFY_ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.delenv("GREYWATCH_SECRET_KEY", raising=False)
    monkeypatch.delenv("GREYWATCH_SECRET_KEY_FILE", raising=False)


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "egress.db"
    monkeypatch.setenv("GREYWATCH_DB", str(path))
    monkeypatch.setenv("GREYWATCH_REQUIRE_BACKUP", "0")
    ensure_database_file_exists(path)
    migrate(str(path))
    return path


def _raw_secret(path, target_id):
    connection = sqlite3.connect(path)
    try:
        return connection.execute(
            "SELECT webhook_secret FROM notification_targets WHERE id = ?", (target_id,)
        ).fetchone()[0]
    finally:
        connection.close()


# --------------------------------------------------------------------------- #
# Static URL validation
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.slack.com/services/T000/B000/XXXX",
        "https://example.com:8443/greywatch",
        "https://8.8.8.8/hook",
        "https://[2606:4700:4700::1111]/hook",
    ],
)
def test_public_https_urls_are_accepted(url):
    egress.validate_webhook_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:2019/load",          # Caddy admin API
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",  # cloud metadata
        "https://10.0.0.5/hook",
        "https://192.168.1.10/hook",
        "https://172.16.0.1/hook",
        "https://100.64.0.1/hook",              # carrier-grade NAT
        "https://0.0.0.0/hook",
        "https://[::1]/hook",
        "https://[fe80::1]/hook",
        "https://[fd00::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",      # IPv4-mapped loopback
        "https://2130706433/hook",              # decimal 127.0.0.1
        "https://0x7f.1/hook",                  # hex shorthand
        "https://0177.0.0.1/hook",              # octal
        "https://localhost/hook",
        "https://api.localhost/hook",
        "https://metadata.google.internal/",
        "https://printer.local/hook",
        "https://intranet/hook",                # single-label name
    ],
)
def test_internal_destinations_are_rejected(url, monkeypatch):
    monkeypatch.setenv("GREYWATCH_NOTIFY_ALLOW_HTTP", "1")  # isolate the host check
    with pytest.raises(egress.UnsafeURLError):
        egress.validate_webhook_url(url)


@pytest.mark.parametrize(
    "url, message",
    [
        ("http://example.com/hook", "https"),
        ("ftp://example.com/hook", "https"),
        ("file:///etc/passwd", "https"),
        ("gopher://example.com/", "https"),
        ("https://user:pass@example.com/hook", "credentials"),
        ("https:///hook", "host"),
        ("https://example.com:99999/hook", "port"),
        ("https://example.com/ho ok", "whitespace"),
        ("", "required"),
    ],
)
def test_malformed_or_insecure_urls_are_rejected(url, message):
    with pytest.raises(egress.UnsafeURLError, match=message):
        egress.validate_webhook_url(url)


def test_http_and_private_targets_require_explicit_opt_in(monkeypatch):
    monkeypatch.setenv("GREYWATCH_NOTIFY_ALLOW_HTTP", "1")
    egress.validate_webhook_url("http://example.com/hook")
    with pytest.raises(egress.UnsafeURLError):
        egress.validate_webhook_url("http://192.168.1.20:8080/hook")
    monkeypatch.setenv("GREYWATCH_NOTIFY_ALLOW_PRIVATE_TARGETS", "1")
    egress.validate_webhook_url("http://192.168.1.20:8080/hook")


# --------------------------------------------------------------------------- #
# Send-time resolution and pinning (DNS rebinding)
# --------------------------------------------------------------------------- #


def test_hostname_resolving_to_private_address_is_blocked():
    with pytest.raises(egress.UnsafeURLError, match="resolves to a private"):
        egress.pinned_request_parts(
            "https://rebind.example.com/hook", resolver=lambda host, port: ["127.0.0.1"]
        )


def test_any_private_answer_blocks_the_whole_name():
    with pytest.raises(egress.UnsafeURLError):
        egress.resolve_public_addresses(
            "mixed.example.com", 443, resolver=lambda h, p: ["93.184.215.14", "10.0.0.1"]
        )


def test_connection_is_pinned_to_the_vetted_address():
    pinned, host_header, sni = egress.pinned_request_parts(
        "https://hooks.example.com/path?q=1", resolver=lambda h, p: ["93.184.215.14"]
    )
    assert pinned == "https://93.184.215.14:443/path?q=1"
    assert host_header == "hooks.example.com"
    assert sni == "hooks.example.com"


def test_ipv6_pin_is_bracketed():
    pinned, _, _ = egress.pinned_request_parts(
        "https://v6.example.com:8443/h", resolver=lambda h, p: ["2606:4700::1111"]
    )
    assert pinned == "https://[2606:4700::1111]:8443/h"


def test_transport_refuses_stored_internal_target_without_network(monkeypatch):
    """A target that bypassed validation (e.g. an old row) is still blocked at send."""
    import httpx

    def _no_network(*args, **kwargs):  # pragma: no cover - must not be reached
        raise AssertionError("transport attempted a network call")

    monkeypatch.setattr(httpx.Client, "post", _no_network)
    transport = notify.WebhookTransport()
    target = notify.NotificationTarget(
        id=1, name="legacy", type="webhook", enabled=True, min_severity="low",
        rule_ids=None, webhook_url="http://127.0.0.1:2019/load", webhook_secret=None,
        email_to=None, email_from=None, digest_seconds=None,
        created_at="", updated_at="",
    )
    result = transport.send(target, {"event": "alert"}, idempotency_key="k")
    assert result.ok is False
    assert result.error.startswith("blocked:")


# --------------------------------------------------------------------------- #
# Admin API / target CRUD
# --------------------------------------------------------------------------- #


def test_create_target_rejects_ssrf_url(db):
    with pytest.raises(ValueError, match="private, loopback or link-local"):
        notify.create_target(
            {"name": "evil", "type": "webhook", "webhook": {"url": "https://169.254.169.254/"}}
        )


def test_update_target_rejects_ssrf_url(db):
    target = notify.create_target(
        {"name": "ok", "type": "webhook", "webhook": {"url": "https://example.com/h"}}
    )
    with pytest.raises(ValueError):
        notify.update_target(target["id"], {"webhook": {"url": "https://localhost/h"}})


def test_admin_api_returns_400_for_internal_webhook(db, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    monkeypatch.setenv("GREYWATCH_API_TOKEN", "egress-token")
    monkeypatch.setenv("GREYWATCH_NOTIFY_WORKER", "0")
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/admin/notifications",
            headers={"Authorization": "Bearer egress-token"},
            json={"name": "caddy", "type": "webhook",
                  "webhook": {"url": "http://127.0.0.1:2019/load"}},
        )
    assert response.status_code == 400
    assert "https" in response.json()["detail"]


# --------------------------------------------------------------------------- #
# At-rest encryption of webhook secrets
# --------------------------------------------------------------------------- #


def test_secret_is_encrypted_in_the_database(db):
    target = notify.create_target(
        {"name": "signed", "type": "webhook",
         "webhook": {"url": "https://example.com/h", "secret": "hunter2"}}
    )
    stored = _raw_secret(db, target["id"])
    assert stored.startswith(secret_box.PREFIX)
    assert "hunter2" not in stored
    assert secret_box.decrypt(stored) == "hunter2"
    assert target["webhook"]["has_secret"] is True


def test_key_file_is_created_owner_only(db):
    notify.create_target(
        {"name": "signed", "type": "webhook",
         "webhook": {"url": "https://example.com/h", "secret": "s"}}
    )
    key_path = db.parent / secret_box.KEY_FILENAME
    assert key_path.exists()
    assert key_path.stat().st_mode & 0o777 == 0o600


def test_partial_update_keeps_the_encrypted_secret(db):
    target = notify.create_target(
        {"name": "signed", "type": "webhook",
         "webhook": {"url": "https://example.com/h", "secret": "keep-me"}}
    )
    before = _raw_secret(db, target["id"])
    notify.update_target(target["id"], {"min_severity": "high"})
    notify.update_target(target["id"], {"webhook": {"url": "https://example.org/h"}})
    assert _raw_secret(db, target["id"]) == before
    notify.update_target(target["id"], {"webhook": {"secret": "rotated"}})
    assert secret_box.decrypt(_raw_secret(db, target["id"])) == "rotated"


def test_legacy_plaintext_secret_is_upgraded(db):
    target = notify.create_target(
        {"name": "old", "type": "webhook", "webhook": {"url": "https://example.com/h"}}
    )
    connection = sqlite3.connect(db)
    connection.row_factory = sqlite3.Row
    connection.execute(
        "UPDATE notification_targets SET webhook_secret = 'plain' WHERE id = ?", (target["id"],)
    )
    assert notify.encrypt_legacy_secrets(connection) == 1
    assert notify.encrypt_legacy_secrets(connection) == 0
    connection.commit()
    connection.close()
    stored = _raw_secret(db, target["id"])
    assert secret_box.is_encrypted(stored) and secret_box.decrypt(stored) == "plain"


def test_wrong_key_fails_delivery_visibly_instead_of_sending_unsigned(db, monkeypatch):
    target = notify.create_target(
        {"name": "signed", "type": "webhook",
         "webhook": {"url": "https://example.com/h", "secret": "s"}}
    )
    import base64
    import os

    monkeypatch.setenv(
        "GREYWATCH_SECRET_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode()
    )
    with notify._connect() as connection:
        loaded = notify._load_targets(connection)[0]
    assert loaded.secret_error is True and loaded.webhook_secret is None
    result = notify.WebhookTransport(sender=lambda *a: (204, None)).send(
        loaded, {"event": "alert"}, idempotency_key="k"
    )
    assert result.ok is False and "decrypted" in result.error
    assert loaded.public()["webhook"]["has_secret"] is True


def test_invalid_configured_key_is_rejected(monkeypatch):
    monkeypatch.setenv("GREYWATCH_SECRET_KEY", "too-short")
    with pytest.raises(secret_box.SecretBoxError):
        secret_box.encrypt("x")


def test_transport_sends_to_pinned_ip_with_original_host_and_sni(monkeypatch):
    import httpx

    captured = {}

    class _Response:
        status_code = 204

    def _capture(self, url, *, content, headers, extensions):
        captured.update(url=url, headers=headers, extensions=extensions,
                        follow=self.follow_redirects)
        return _Response()

    monkeypatch.setattr(egress, "_system_resolver", lambda host, port: ["93.184.215.14"])
    monkeypatch.setattr(httpx.Client, "post", _capture)
    target = notify.NotificationTarget(
        id=1, name="t", type="webhook", enabled=True, min_severity="low",
        rule_ids=None, webhook_url="https://hooks.example.com/in", webhook_secret="s",
        email_to=None, email_from=None, digest_seconds=None, created_at="", updated_at="",
    )
    result = notify.WebhookTransport().send(target, {"event": "alert"}, idempotency_key="k")
    assert result.ok is True
    assert captured["url"] == "https://93.184.215.14:443/in"
    assert captured["headers"]["Host"] == "hooks.example.com"
    assert captured["extensions"] == {"sni_hostname": "hooks.example.com"}
    assert captured["follow"] is False
