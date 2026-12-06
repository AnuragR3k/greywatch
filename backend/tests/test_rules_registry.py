"""Tests for the detection-rule registry (``backend/app/rules.py``).

These tests pin the *definition* layer: every rule carries the metadata the
plan requires (id, severity, threshold/window, incident key, evidence query),
the ATT&CK mapping is present, and the evidence specification for the two
original rules matches the pre-registry SQL semantics. Runtime behaviour for the
new rules lives in ``test_rules_new.py``; the untouched SSH/Suricata evidence
regressions remain in ``test_siem.py`` / ``test_suricata.py``.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.app import rules, siem
from backend.app.siem import _connection, get_alert_detail, initialize_database


EXPECTED_ATTACK_IDS = {
    "SSH_BRUTE_FORCE": "T1110",
    "SURICATA_ALERT": "T1046",
    "SUDO_ABUSE": "T1548.003",
    "NEW_USER_CREATED": "T1136.001",
    "SSH_LOGIN_NEW_SOURCE": "T1078",
    "PORT_SCAN": "T1046",
    "PAM_AUTH_FAILURE_BURST": "T1110",
}


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("GREYWATCH_DB", str(tmp_path / "registry.db"))
    monkeypatch.setenv("GREYWATCH_ALLOW_LEGACY_INIT", "1")
    initialize_database()
    yield


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def test_every_rule_declares_its_definition():
    """Every registered rule is complete and ATT&CK-mapped."""
    registered = rules.all_rules()
    assert [rule.id for rule in registered] == list(EXPECTED_ATTACK_IDS)

    for rule in registered:
        assert rule.id
        assert rule.title
        assert rule.severity in {"critical", "high", "medium", "low", "info"}
        assert rule.attack_id
        assert rule.attack_id == EXPECTED_ATTACK_IDS[rule.id]
        assert rule.threshold >= 1
        assert rule.window_minutes >= 1
        assert callable(rule.incident_conditions)
        assert callable(rule.evidence)
        # Every registered rule documents at least one ATT&CK reference.
        assert rule.references
        assert all("attack.mitre.org" in ref for ref in rule.references)


def test_get_rule_round_trips_and_unknown_is_none():
    assert rules.get_rule("SSH_BRUTE_FORCE") is not None
    assert rules.get_rule("SURICATA_ALERT") is not None
    assert rules.get_rule("DOES_NOT_EXIST") is None
    assert rules.get_rule(None) is None


def test_duplicate_registration_is_rejected():
    existing = rules.get_rule("SSH_BRUTE_FORCE")
    with pytest.raises(ValueError):
        rules.register_rule(existing)


def test_ssh_evidence_spec_matches_pre_registry_semantics():
    """SSH evidence stays ``source_ip + ssh_login_failed`` in a 5-minute window."""
    end = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    alert = {
        "rule_id": "SSH_BRUTE_FORCE",
        "source_ip": "203.0.113.10",
        "created_at": _iso(end - timedelta(minutes=30)),
        "last_triggered_at": _iso(end),
    }

    spec = rules.get_rule("SSH_BRUTE_FORCE").evidence(alert)

    assert spec.window_end == _iso(end)
    assert spec.window_start == _iso(end - timedelta(minutes=5))
    assert spec.params == (alert["source_ip"], spec.window_start, spec.window_end)
    # Conditions are exactly the historical query, in order.
    assert spec.conditions == (
        "source_ip = ?",
        "event_type = 'ssh_login_failed'",
        "timestamp >= ?",
        "timestamp <= ?",
    )


def test_suricata_evidence_spec_uses_full_lifetime_window():
    created = datetime(2026, 10, 12, 8, 0, 0, tzinfo=timezone.utc)
    triggered = created + timedelta(minutes=20)
    alert = {
        "rule_id": "SURICATA_ALERT",
        "source_ip": "203.0.113.66",
        "dest_ip": "198.51.100.7",
        "src_port": 51022,
        "dest_port": 22,
        "proto": "TCP",
        "signature": "ET SCAN test",
        "signature_id": 2023001,
        "category": "attempted-recon",
        "created_at": _iso(created),
        "last_triggered_at": _iso(triggered),
    }

    spec = rules.get_rule("SURICATA_ALERT").evidence(alert)

    assert spec.window_start == _iso(created)
    assert spec.window_end == _iso(triggered)
    assert spec.conditions[0] == "event_type = 'suricata_alert'"
    assert spec.conditions[-2:] == ("timestamp >= ?", "timestamp <= ?")
    # Key values (signature identity + 5-tuple) precede the time bounds.
    assert spec.params[:7] == (
        2023001,
        "ET SCAN test",
        "203.0.113.66",
        "198.51.100.7",
        51022,
        22,
        "TCP",
    )
    assert spec.params[-2:] == (spec.window_start, spec.window_end)


def test_incident_conditions_are_null_safe_for_suricata():
    rule = rules.get_rule("SURICATA_ALERT")
    conditions, values = rule.incident_conditions(
        {
            "signature_id": 1,
            "signature": "sig",
            "source_ip": "1.2.3.4",
            "dest_ip": "5.6.7.8",
            "src_port": None,
            "dest_port": 22,
            "proto": "TCP",
            "category": "recon",
        }
    )
    # A known signature identity does NOT add category to the key.
    assert len(conditions) == 7
    assert all("IS ?" in c for c in conditions)
    assert "category IS ?" not in conditions


def test_unknown_rule_evidence_fails_safe(db):
    """An unregistered rule yields no evidence but a coherent window."""
    with _connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO alerts (
                created_at, rule_id, title, severity, source_ip, description,
                event_count, status, last_triggered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (
                "2026-10-12T10:00:00+00:00",
                "FUTURE_RULE",
                "Future rule",
                "low",
                "203.0.113.10",
                "future",
                1,
                "2026-10-12T10:05:00+00:00",
            ),
        )
        alert_id = cursor.lastrowid

    detail = get_alert_detail(alert_id)

    assert detail is not None
    assert detail["evidence_events"] == []
    assert detail["evidence_window_start"] == "2026-10-12T10:00:00+00:00"
    assert detail["evidence_window_end"] == "2026-10-12T10:05:00+00:00"


def test_siem_reexports_registry_constants():
    """Backwards-compatible constants still resolve from ``siem``."""
    assert siem.BRUTE_FORCE_THRESHOLD == rules.BRUTE_FORCE_THRESHOLD
    assert siem.BRUTE_FORCE_WINDOW_MINUTES == rules.BRUTE_FORCE_WINDOW_MINUTES
    assert siem.SURICATA_ALERT_WINDOW_MINUTES == rules.SURICATA_ALERT_WINDOW_MINUTES
    assert siem.SURICATA_ALERT_RULE == rules.SURICATA_ALERT_RULE