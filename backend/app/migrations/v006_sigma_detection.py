"""Sigma detection schema migration (version 6).

Adds the two tables behind Sigma rule support (:mod:`backend.app.sigma`):

* ``alert_evidence`` -- the exact events that made an alert fire, one row per
  ``(alert_id, event_id)``.  Built-in rules describe their evidence as a SQL
  window over ``events``; a Sigma condition cannot be expressed that way, so
  Sigma alerts link their matched events explicitly.  Alert detail and
  retention protection both read this table through the rule registry.
* ``sigma_matches`` -- every event matched by a Sigma rule that has an
  aggregation (``| count() by field > N``), keyed by the rule and its group
  value, so the count over the rule's ``timeframe`` survives across ingest
  batches.  Old rows are pruned as windows slide.

Both tables cascade on event deletion so retention never leaves dangling
rows.  The migration is idempotent (``IF NOT EXISTS``) and is applied by the
transactional runner (backup preflight + schema verification).
"""

from __future__ import annotations

from backend.app.migration_registry import Migration

#: Descriptor for this migration.
MIGRATION = Migration(6, "sigma_detection")


def up(connection) -> None:
    """Create the alert-evidence link table and the Sigma match log.

    Precondition:
    - Migrations v1-v5 are applied (``alerts`` and ``events`` exist).
    """
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_evidence (
            alert_id INTEGER NOT NULL,
            event_id INTEGER NOT NULL,
            added_at TEXT NOT NULL,
            PRIMARY KEY (alert_id, event_id),
            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
            FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
        )
        """
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_alert_evidence_event "
        "ON alert_evidence(event_id)"
    )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS sigma_matches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id TEXT NOT NULL,
            group_key TEXT NOT NULL,
            event_id INTEGER NOT NULL,
            matched_at TEXT NOT NULL,
            field_value TEXT,
            FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
        )
        """
    )
    connection.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_sigma_matches_rule_event "
        "ON sigma_matches(rule_id, event_id)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_sigma_matches_window "
        "ON sigma_matches(rule_id, group_key, matched_at)"
    )
