"""Notification delivery schema migration (version 5).

Adds the durable outbox and delivery-log tables used by
:mod:`backend.app.notify`:

* ``notification_targets`` -- routing configuration (webhook / email).  A
  webhook secret may be stored here but is never returned by the admin API;
  SMTP credentials are never stored at all (environment only).
* ``notification_outbox`` -- one row per (alert, target) queued in the same
  transaction that creates the alert.  The serialized payload is the snapshot
  that will be delivered, so the delivery is stable across retries.
* ``notification_deliveries`` -- the observable delivery state (``pending`` /
  ``sent`` / ``failed``) with attempt count, response code, and last error.
  This is what the admin delivery log reads.

``alert_id`` is nullable so the admin "send test" path can queue a synthetic
delivery that is not tied to a real alert while still exercising the same
transports and retry machinery.

The migration is idempotent (``IF NOT EXISTS``) and is applied by the existing
transactional runner, which performs the backup preflight and verifies the
resulting schema before stamping the ledger.
"""

from __future__ import annotations

from backend.app.migration_registry import Migration

#: Descriptor for this migration.
MIGRATION = Migration(5, "notifications")


def up(connection) -> None:
    """Create notification target / outbox / delivery tables and indexes.

    Precondition:
    - Migrations v1-v4 are applied (``alerts`` exists and the ledger is valid).
    """
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS notification_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL CHECK (type IN ('webhook', 'email')),
            enabled INTEGER NOT NULL DEFAULT 1,
            min_severity TEXT NOT NULL DEFAULT 'low'
                CHECK (min_severity IN ('low', 'medium', 'high')),
            rule_ids TEXT,
            webhook_url TEXT,
            webhook_secret TEXT,
            email_to TEXT,
            email_from TEXT,
            digest_seconds INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS notification_outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER,
            target_id INTEGER NOT NULL,
            payload TEXT NOT NULL,
            next_attempt_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
            FOREIGN KEY (target_id) REFERENCES notification_targets(id) ON DELETE CASCADE
        )
        """
    )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS notification_deliveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            outbox_id INTEGER NOT NULL UNIQUE,
            target_id INTEGER NOT NULL,
            alert_id INTEGER,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'sent', 'failed')),
            attempts INTEGER NOT NULL DEFAULT 0,
            response_code INTEGER,
            error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (outbox_id) REFERENCES notification_outbox(id) ON DELETE CASCADE,
            FOREIGN KEY (target_id) REFERENCES notification_targets(id) ON DELETE CASCADE,
            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
        )
        """
    )

    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_notification_targets_enabled "
        "ON notification_targets(enabled)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_notification_targets_type "
        "ON notification_targets(type)"
    )
    connection.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_outbox_alert_target "
        "ON notification_outbox(alert_id, target_id)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_notification_outbox_next_attempt "
        "ON notification_outbox(next_attempt_at)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_notification_deliveries_target "
        "ON notification_deliveries(target_id)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_notification_deliveries_status "
        "ON notification_deliveries(status)"
    )


def down() -> None:
    """No automatic downgrade for v5.

    Rolling back would drop the delivery log and any queued alerts.  Restore a
    verified pre-migration backup instead.
    """
    raise NotImplementedError(
        "Migration v5 (notifications) has no automatic downgrade; "
        "restore a pre-migration database backup instead."
    )