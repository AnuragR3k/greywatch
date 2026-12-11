"""Tests for the outbound notification delivery pipeline (WS1 + WS2).

Coverage:
  * one outbox row per (new alert, matching target), queued transactionally;
  * webhook success marks the delivery ``sent`` and signs the payload;
  * 5xx / timeout retries back off and then dead-letter at ``max_attempts``;
  * an unreachable target cannot delay or lose an ingestion;
  * email digest batching produces one message per drain, not one per alert;
  * unset SMTP is a no-op and leaves the pipeline unaffected;
  * a fresh drainer resumes pending work from the durable outbox;
  * the admin API contract (secrets never returned, delivery log shapes).

No test touches the network: transports are injected fakes.
"""

from __future__ import annotations

import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest

from backend.app import notify
from backend.app import siem
from backend.app.migration_state import ensure_database_file_exists
from backend.app.migrations.runner import migrate


# --------------------------------------------------------------------------- #
# Fixtures / helpers
# --------------------------------------------------------------------------- #


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "notify.db"
    monkeypatch.setenv("GREYWATCH_DB", str(path))
    monkeypatch.setenv("GREYWATCH_REQUIRE_BACKUP", "0")
    monkeypatch.setenv("GREYWATCH_ALLOW_LEGACY_INIT", "1")
    ensure_database_file_exists(path)
    migrate(str(path))
    return path


def _ssh_failure(ip: str, index: int) -> dict:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return {
        "timestamp": now,
        "host": "web-01",
        "event_type": "ssh_login_failed",
        "username": "root",
        "source_ip": ip,
        "severity": "medium",
        "raw_message": f"Failed password for root from {ip} port 22 ssh2 #{index}",
        "source": None,
        "source_record_id": None,
    }


def _raise_alert(ip: str = "203.0.113.9") -> dict:
    events = [_ssh_failure(ip, i) for i in range(siem.BRUTE_FORCE_THRESHOLD)]
    return siem.ingest_events(events)


def _rows(db, sql: str, params: tuple = ()) -> list[dict]:
    connection = sqlite3.connect(db)
    connection.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in connection.execute(sql, params).fetchall()]
    finally:
        connection.close()


class FakeWebhook:
    def __init__(self, statuses=None, *, raises: Exception | None = None):
        self.statuses = list(statuses) if statuses is not None else [200]
        self.raises = raises
        self.calls: list[tuple[str, bytes, dict]] = []

    def send(self, target, payload, *, idempotency_key):
        self.calls.append((target.name, payload, dict(payload)))
        if self.raises is not None:
            # Mimic the transport surfacing a network failure as a result.
            exc = self.raises
            return notify.DeliveryResult(False, None, f"{type(exc).__name__}: {exc}")
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        ok = 200 <= status < 300
        return notify.DeliveryResult(ok=ok, response_code=status, error=None if ok else f"HTTP {status}")


class CapturingWebhook(notify.WebhookTransport):
    """Real transport code path with an injected low-level sender."""

    def __init__(self, *, status=200, secret_expected=None):
        self.sent: list[dict] = []
        self._status = status
        self._secret_expected = secret_expected

        def sender(url, body, headers):
            self.sent.append({"url": url, "body": body, "headers": dict(headers)})
            return status, None

        super().__init__(sender=sender)


class FakeEmail:
    def __init__(self):
        self.configured = True
        self.calls: list[list[dict]] = []

    def send_digest(self, target, alerts, *, idempotency_key):
        alerts = list(alerts)
        self.calls.append(alerts)
        return notify.DeliveryResult(True, None, None)


# --------------------------------------------------------------------------- #
# Enqueue
# --------------------------------------------------------------------------- #


def test_enqueue_writes_exactly_one_outbox_row_per_matching_target(db):
    notify.create_target(
        {"name": "all-low", "type": "webhook", "min_severity": "low",
         "webhook": {"url": "https://example.test/all"}}
    )
    notify.create_target(
        {"name": "high-only", "type": "webhook", "min_severity": "high",
         "webhook": {"url": "https://example.test/high"}}
    )
    notify.create_target(
        {"name": "other-rule", "type": "webhook", "min_severity": "low",
         "rule_ids": ["SURICATA_ALERT"], "webhook": {"url": "https://example.test/rule"}}
    )

    result = _raise_alert()
    assert len(result["alerts"]) == 1

    outbox = _rows(db, "SELECT alert_id, target_id FROM notification_outbox")
    # Only the two severity-matching targets received a row; the rule-scoped
    # target did not match SSH_BRUTE_FORCE.
    assert len(outbox) == 2
    deliveries = _rows(db, "SELECT status FROM notification_deliveries")
    assert len(deliveries) == 2
    assert all(row["status"] == "pending" for row in deliveries)

    # Re-evaluating the same open alert must not enqueue duplicates.
    _raise_alert()
    assert len(_rows(db, "SELECT id FROM notification_outbox")) == 2


def test_enqueue_is_a_noop_without_v5_tables(tmp_path, monkeypatch):
    """Legacy initialize_database() databases lack the notification tables."""
    path = tmp_path / "legacy.db"
    monkeypatch.setenv("GREYWATCH_DB", str(path))
    monkeypatch.setenv("GREYWATCH_ALLOW_LEGACY_INIT", "1")
    siem.initialize_database()

    result = _raise_alert()
    assert len(result["alerts"]) == 1
    tables = {row["name"] for row in _rows(path, "SELECT name FROM sqlite_master WHERE type='table'")}
    assert "notification_outbox" not in tables


# --------------------------------------------------------------------------- #
# Webhook delivery
# --------------------------------------------------------------------------- #


def test_webhook_success_marks_delivery_sent(db):
    notify.create_target(
        {"name": "hook", "type": "webhook", "webhook": {
            "url": "https://example.test/hook", "secret": "top-secret"}}
    )
    _raise_alert()

    transport = CapturingWebhook(status=204)
    stats = notify.drain_once(
        config=notify.DeliveryConfig(max_attempts=3),
        transports={"webhook": transport},
    )

    assert stats.sent == 1
    delivery = _rows(db, "SELECT * FROM notification_deliveries")[0]
    assert delivery["status"] == "sent"
    assert delivery["attempts"] == 1
    assert delivery["response_code"] == 204
    assert delivery["error"] is None

    assert len(transport.sent) == 1
    sent = transport.sent[0]
    import json

    payload = json.loads(sent["body"])
    assert payload["schema_version"] == notify.SCHEMA_VERSION
    assert payload["event"] == notify.ALERT_EVENT
    assert payload["idempotency_key"].startswith("alert-")
    assert sent["headers"]["X-Greywatch-Delivery"] == payload["idempotency_key"]
    expected = notify.build_signature("top-secret", sent["body"])
    assert sent["headers"]["X-Greywatch-Signature"] == expected


def test_webhook_retries_5xx_then_dead_letters(db):
    notify.create_target(
        {"name": "broken", "type": "webhook",
         "webhook": {"url": "https://example.test/broken"}}
    )
    _raise_alert()

    transport = FakeWebhook(statuses=[500])
    config = notify.DeliveryConfig(max_attempts=3, backoff_seconds=0, backoff_factor=1)

    now = datetime.now(timezone.utc)
    for _ in range(3):
        notify.drain_once(config=config, transports={"webhook": transport}, now=now)
        now += timedelta(seconds=1)

    delivery = _rows(db, "SELECT * FROM notification_deliveries")[0]
    assert delivery["status"] == "failed"
    assert delivery["attempts"] == 3
    assert delivery["response_code"] == 500
    assert "HTTP 500" in delivery["error"]
    # No further attempts are made after the dead-letter.
    notify.drain_once(
        config=config, transports={"webhook": transport}, now=now + timedelta(minutes=5)
    )
    assert _rows(db, "SELECT attempts FROM notification_deliveries")[0]["attempts"] == 3


def test_webhook_timeout_retries_then_succeeds(db):
    notify.create_target(
        {"name": "flaky", "type": "webhook",
         "webhook": {"url": "https://example.test/flaky"}}
    )
    _raise_alert()

    class Flaky:
        def __init__(self):
            self.calls = 0

        def send(self, target, payload, *, idempotency_key):
            self.calls += 1
            if self.calls == 1:
                return notify.DeliveryResult(False, None, "timeout: read timed out")
            return notify.DeliveryResult(True, 200, None)

    transport = Flaky()
    config = notify.DeliveryConfig(max_attempts=3, backoff_seconds=0, backoff_factor=1)
    now = datetime.now(timezone.utc)
    notify.drain_once(config=config, transports={"webhook": transport}, now=now)
    assert _rows(db, "SELECT status, attempts FROM notification_deliveries")[0] == {
        "status": "pending", "attempts": 1
    }
    notify.drain_once(
        config=config, transports={"webhook": transport}, now=now + timedelta(seconds=1)
    )
    delivery = _rows(db, "SELECT * FROM notification_deliveries")[0]
    assert delivery["status"] == "sent"
    assert delivery["attempts"] == 2
    assert transport.calls == 2


# --------------------------------------------------------------------------- #
# Ingest isolation: a down target must not delay or lose an ingestion
# --------------------------------------------------------------------------- #


def test_unroutable_target_does_not_delay_or_lose_ingestion(db):
    notify.create_target(
        {"name": "down", "type": "webhook",
         "webhook": {"url": "https://unreachable.example.test:9/hook"}}
    )

    started = time.monotonic()
    result = _raise_alert("198.51.100.7")
    elapsed = time.monotonic() - started

    # The enqueue is a local INSERT; the target is never contacted on ingest.
    assert elapsed < 2.0, f"ingest took {elapsed:.3f}s with a down target"
    assert len(result["events"]) == siem.BRUTE_FORCE_THRESHOLD
    assert len(result["alerts"]) == 1

    # Even a delivery attempt that times out leaves stored events/alerts intact.
    class Timeout:
        def send(self, target, payload, *, idempotency_key):
            return notify.DeliveryResult(False, None, "timeout: connect timed out")

    notify.drain_once(
        config=notify.DeliveryConfig(max_attempts=2, backoff_seconds=0),
        transports={"webhook": Timeout()},
    )
    events = _rows(db, "SELECT id FROM events")
    alerts = _rows(db, "SELECT id, status FROM alerts")
    assert len(events) == siem.BRUTE_FORCE_THRESHOLD
    assert len(alerts) == 1
    assert alerts[0]["status"] == "open"


# --------------------------------------------------------------------------- #
# Email digest
# --------------------------------------------------------------------------- #


def test_email_digest_batches_a_burst_into_one_message(db):
    notify.create_target(
        {"name": "email", "type": "email",
         "email": {"to": ["soc@example.test"], "from": "gw@example.test"},
         "digest_seconds": 0}
    )

    # Three distinct source IPs -> three alerts in a single ingestion window.
    for ip in ("203.0.113.10", "203.0.113.11", "203.0.113.12"):
        siem.ingest_events([_ssh_failure(ip, n) for n in range(siem.BRUTE_FORCE_THRESHOLD)])

    queued = _rows(db, "SELECT id FROM notification_deliveries WHERE status='pending'")
    assert len(queued) == 3

    email = FakeEmail()
    stats = notify.drain_once(
        config=notify.DeliveryConfig(digest_seconds=0),
        transports={"email": email},
    )

    assert stats.emails_sent == 1
    assert len(email.calls) == 1
    assert len(email.calls[0]) == 3
    statuses = {row["status"] for row in _rows(db, "SELECT status FROM notification_deliveries")}
    assert statuses == {"sent"}


def test_smtp_unset_is_a_noop_and_leaves_pipeline_intact(db):
    notify.create_target(
        {"name": "email", "type": "email",
         "email": {"to": ["soc@example.test"], "from": "gw@example.test"},
         "digest_seconds": 0}
    )
    result = _raise_alert("198.51.100.44")
    assert len(result["alerts"]) == 1

    config = notify.DeliveryConfig(smtp=notify.SmtpConfig())  # not configured
    assert config.smtp.configured is False
    stats = notify.drain_once(config=config)

    assert stats.skipped == 1
    delivery = _rows(db, "SELECT * FROM notification_deliveries")[0]
    assert delivery["status"] == "pending"
    assert delivery["attempts"] == 0
    # Ingestion and detection are unaffected.
    assert len(_rows(db, "SELECT id FROM events")) == siem.BRUTE_FORCE_THRESHOLD


# --------------------------------------------------------------------------- #
# Restart durability
# --------------------------------------------------------------------------- #


def test_restart_resumes_pending_delivery_from_the_outbox(db):
    notify.create_target(
        {"name": "hook", "type": "webhook",
         "webhook": {"url": "https://example.test/hook"}}
    )
    _raise_alert()

    # Nothing was drained yet: the state lives only in the database.
    assert _rows(db, "SELECT status FROM notification_deliveries")[0]["status"] == "pending"

    # A brand-new drainer (simulating a process restart) picks up the row.
    transport = FakeWebhook(statuses=[200])
    stats = notify.drain_once(
        config=notify.DeliveryConfig(), transports={"webhook": transport}
    )
    assert stats.sent == 1
    assert _rows(db, "SELECT status FROM notification_deliveries")[0]["status"] == "sent"


# --------------------------------------------------------------------------- #
# Admin API contract
# --------------------------------------------------------------------------- #


def test_admin_notification_api_contract(db, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    monkeypatch.setenv("GREYWATCH_API_TOKEN", "notify-test-token")
    monkeypatch.setenv("GREYWATCH_NOTIFY_WORKER", "0")
    headers = {"Authorization": "Bearer notify-test-token"}

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/admin/notifications",
            headers=headers,
            json={
                "name": "ops-hook",
                "type": "webhook",
                "min_severity": "medium",
                "webhook": {"url": "https://example.test/ops", "secret": "hunter2"},
            },
        )
        assert created.status_code == 200, created.text
        target = created.json()
        assert target["webhook"] == {"url": "https://example.test/ops", "has_secret": True}
        assert "hunter2" not in created.text
        assert target["email"] == {"to": [], "from": None}

        listed = client.get("/api/v1/admin/notifications", headers=headers).json()
        assert listed["count"] == 1 and listed["targets"][0]["id"] == target["id"]

        patched = client.patch(
            f"/api/v1/admin/notifications/{target['id']}",
            headers=headers,
            json={"enabled": False, "min_severity": "high"},
        )
        assert patched.status_code == 200
        assert patched.json()["enabled"] is False
        assert patched.json()["min_severity"] == "high"
        assert patched.json()["webhook"]["has_secret"] is True

        deliveries = client.get(
            f"/api/v1/admin/notifications/{target['id']}/deliveries", headers=headers
        ).json()
        assert deliveries["total"] == 0 and deliveries["deliveries"] == []

        deleted = client.delete(
            f"/api/v1/admin/notifications/{target['id']}", headers=headers
        )
        assert deleted.status_code == 200 and deleted.json()["deleted"] is True

        missing = client.get(
            f"/api/v1/admin/notifications/{target['id']}/deliveries", headers=headers
        )
        assert missing.status_code == 404