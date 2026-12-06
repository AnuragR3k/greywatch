"""Hermetic tests for the new registry-backed Linux detection rules.

Covers ``SUDO_ABUSE``, ``NEW_USER_CREATED``, ``SSH_LOGIN_NEW_SOURCE``,
``PORT_SCAN`` and ``PAM_AUTH_FAILURE_BURST``.

Each rule is checked for: firing at threshold, staying quiet below it, correct
evidence, per-key isolation, and no cross-rule interference. Every test runs
against an isolated temp database (the conftest guard would redirect an unset
``GREYWATCH_DB`` anyway, but these set it explicitly).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.app import siem
from backend.app.siem import (
    _connection,
    _protected_event_ids,
    get_alert_detail,
    ingest_events,
    initialize_database,
)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("GREYWATCH_DB", str(tmp_path / "rules_new.db"))
    monkeypatch.setenv("GREYWATCH_ALLOW_LEGACY_INIT", "1")
    initialize_database()
    yield


def _ts(seconds_ago: int = 30) -> str:
    """A timestamp comfortably inside a 5-minute detection window."""
    return (
        datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    ).isoformat(timespec="seconds")


def _event(
    event_type: str,
    *,
    username: str | None = None,
    source_ip: str | None = None,
    raw_message: str = "",
    ts: str | None = None,
    **extra,
) -> dict:
    event = {
        "timestamp": ts or _ts(),
        "host": "lab-host",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "severity": "medium",
        "raw_message": raw_message or f"{event_type} event",
        "source": "test",
    }
    event.update(extra)
    return event


def _sudo_failure(username: str, ts: str | None = None) -> dict:
    return _event(
        "pam_auth_failed",
        username=username,
        raw_message=(
            "pam_unix(sudo:auth): authentication failure; logname= uid=0 "
            f"euid=0 tty=/dev/pts/0 ruser= rhost= user={username}"
        ),
        ts=ts,
    )


def _pam_failure(username: str, ts: str | None = None) -> dict:
    return _event(
        "pam_auth_failed",
        username=username,
        raw_message=(
            "pam_unix(login:auth): authentication failure; logname= uid=0 "
            f"euid=0 tty=tty1 ruser= rhost= user={username}"
        ),
        ts=ts,
    )


def _sudo_command(username: str, ts: str | None = None) -> dict:
    return _event(
        "sudo_command",
        username=username,
        raw_message=(
            f"root : TTY=pts/0 ; PWD=/root ; USER={username} ; "
            "COMMAND=/usr/bin/id"
        ),
        ts=ts,
    )


def _flow(source_ip: str, dest_port: int, ts: str | None = None) -> dict:
    return _event(
        "suricata_flow",
        source_ip=source_ip,
        dest_ip="192.0.2.1",
        src_port=40000,
        dest_port=dest_port,
        proto="TCP",
        signature=None,
        signature_id=None,
        category=None,
        ts=ts,
    )


def _fired(result: dict) -> set[str]:
    return {alert["rule_id"] for alert in result["alerts"]}


def _alerts_for(result: dict, rule_id: str) -> list[dict]:
    return [alert for alert in result["alerts"] if alert["rule_id"] == rule_id]


# --------------------------------------------------------------------------- #
# SUDO_ABUSE (T1548.003)
# --------------------------------------------------------------------------- #


def test_sudo_abuse_fires_at_failure_threshold(db):
    result = ingest_events([_sudo_failure("alice") for _ in range(3)])

    alerts = _alerts_for(result, "SUDO_ABUSE")
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["severity"] == "high"
    assert alert["source_ip"] == "-"          # LOCAL_SOURCE sentinel
    assert alert["category"] == "alice"       # account carried in category
    assert alert["event_count"] == 3

    detail = get_alert_detail(alert["id"])
    assert len(detail["evidence_events"]) == 3
    assert all(e["event_type"] == "pam_auth_failed" for e in detail["evidence_events"])
    assert all(e["username"] == "alice" for e in detail["evidence_events"])
    assert all("sudo" in e["raw_message"] for e in detail["evidence_events"])


def test_sudo_abuse_not_below_threshold(db):
    result = ingest_events([_sudo_failure("alice") for _ in range(2)])
    assert "SUDO_ABUSE" not in _fired(result)
    assert siem.count_alerts(status="all") == 0


def test_sudo_abuse_command_burst_fires(db):
    result = ingest_events([_sudo_command("bob") for _ in range(10)])

    alerts = _alerts_for(result, "SUDO_ABUSE")
    assert len(alerts) == 1
    assert alerts[0]["category"] == "bob"
    assert alerts[0]["event_count"] == 10
    detail = get_alert_detail(alerts[0]["id"])
    assert len(detail["evidence_events"]) == 10
    assert all(e["event_type"] == "sudo_command" for e in detail["evidence_events"])


def test_sudo_command_burst_not_below_threshold(db):
    result = ingest_events([_sudo_command("bob") for _ in range(9)])
    assert "SUDO_ABUSE" not in _fired(result)


def test_sudo_abuse_per_account_isolation(db):
    result = ingest_events(
        [_sudo_failure("alice") for _ in range(3)]
        + [_sudo_failure("bob") for _ in range(3)]
    )

    by_account = {a["category"]: a for a in _alerts_for(result, "SUDO_ABUSE")}
    assert set(by_account) == {"alice", "bob"}
    for account, alert in by_account.items():
        detail = get_alert_detail(alert["id"])
        assert {e["username"] for e in detail["evidence_events"]} == {account}


def test_sudo_abuse_ignores_ssh_and_non_sudo_pam(db):
    # SSH failures only trigger SSH_BRUTE_FORCE, never SUDO_ABUSE.
    ssh = [
        _event(
            "ssh_login_failed",
            username="u",
            source_ip="203.0.113.10",
            raw_message=f"Failed password for u from 203.0.113.10 port {5000 + i} ssh2",
        )
        for i in range(5)
    ]
    result = ingest_events(ssh)
    assert "SUDO_ABUSE" not in _fired(result)
    assert "SSH_BRUTE_FORCE" in _fired(result)

    # Non-sudo PAM failures also do not count toward sudo abuse.
    result = ingest_events([_pam_failure("carol") for _ in range(5)])
    assert "SUDO_ABUSE" not in _fired(result)


# --------------------------------------------------------------------------- #
# NEW_USER_CREATED (T1136.001)
# --------------------------------------------------------------------------- #


def test_new_user_created_fires_with_evidence(db):
    result = ingest_events([_event("user_created", username="evil")])

    alerts = _alerts_for(result, "NEW_USER_CREATED")
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["severity"] == "medium"
    assert alert["source_ip"] == "-"
    assert alert["category"] == "evil"

    detail = get_alert_detail(alert["id"])
    assert len(detail["evidence_events"]) == 1
    assert detail["evidence_events"][0]["event_type"] == "user_created"
    assert detail["evidence_events"][0]["username"] == "evil"


def test_new_user_created_per_account_isolation(db):
    result = ingest_events(
        [
            _event("user_created", username="alice"),
            _event("user_created", username="bob"),
        ]
    )
    categories = {a["category"] for a in _alerts_for(result, "NEW_USER_CREATED")}
    assert categories == {"alice", "bob"}


def test_new_user_created_no_event_no_alert(db):
    result = ingest_events([_event("sudo_session_opened", username="alice")])
    assert "NEW_USER_CREATED" not in _fired(result)


def test_new_user_created_aggregates_same_account(db):
    first = ingest_events([_event("user_created", username="evil")])
    assert len(_alerts_for(first, "NEW_USER_CREATED")) == 1
    alert_id = _alerts_for(first, "NEW_USER_CREATED")[0]["id"]

    # A second creation event for the same account inside the window updates the
    # existing open alert instead of duplicating it.
    second = ingest_events([_event("user_created", username="evil")])
    assert _alerts_for(second, "NEW_USER_CREATED") == []

    detail = get_alert_detail(alert_id)
    assert detail["alert"]["event_count"] == 2
    assert len(detail["evidence_events"]) == 2


# --------------------------------------------------------------------------- #
# SSH_LOGIN_NEW_SOURCE (T1078 / T1021.004)
# --------------------------------------------------------------------------- #


def _success(source_ip: str, username: str = "demo") -> dict:
    return _event(
        "ssh_login_success",
        username=username,
        source_ip=source_ip,
        raw_message=f"Accepted publickey for {username} from {source_ip} port 22 ssh2",
    )


def test_ssh_login_new_source_cold_start_is_suppressed(db):
    """The first-ever successful login establishes baseline without alerting."""
    result = ingest_events([_success("10.0.0.1")])
    assert "SSH_LOGIN_NEW_SOURCE" not in _fired(result)


def test_ssh_login_new_source_fires_for_first_seen_ip(db):
    baseline = ingest_events([_success("10.0.0.1")])
    assert "SSH_LOGIN_NEW_SOURCE" not in _fired(baseline)

    result = ingest_events([_success("10.0.0.2")])
    alerts = _alerts_for(result, "SSH_LOGIN_NEW_SOURCE")
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["source_ip"] == "10.0.0.2"
    assert alert["severity"] == "medium"

    detail = get_alert_detail(alert["id"])
    assert len(detail["evidence_events"]) == 1
    assert detail["evidence_events"][0]["event_type"] == "ssh_login_success"
    assert detail["evidence_events"][0]["source_ip"] == "10.0.0.2"


def test_ssh_login_new_source_known_ip_does_not_refire(db):
    ingest_events([_success("10.0.0.1")])         # baseline
    first = ingest_events([_success("10.0.0.2")])  # alert
    assert len(_alerts_for(first, "SSH_LOGIN_NEW_SOURCE")) == 1

    again = ingest_events([_success("10.0.0.2")])
    assert "SSH_LOGIN_NEW_SOURCE" not in _fired(again)


def test_ssh_login_new_source_per_ip_isolation(db):
    ingest_events([_success("10.0.0.1")])  # baseline
    result = ingest_events([_success("10.0.0.2"), _success("10.0.0.3")])

    ips = {a["source_ip"] for a in _alerts_for(result, "SSH_LOGIN_NEW_SOURCE")}
    assert ips == {"10.0.0.2", "10.0.0.3"}


# --------------------------------------------------------------------------- #
# PORT_SCAN (T1046)
# --------------------------------------------------------------------------- #


def test_port_scan_fires_at_threshold(db):
    flows = [_flow("203.0.113.9", port) for port in range(1, 16)]  # 15 ports
    result = ingest_events(flows)

    alerts = _alerts_for(result, "PORT_SCAN")
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["source_ip"] == "203.0.113.9"
    assert alert["event_count"] == 15

    detail = get_alert_detail(alert["id"])
    assert len(detail["evidence_events"]) == 15
    assert all(e["event_type"] == "suricata_flow" for e in detail["evidence_events"])
    assert {e["dest_port"] for e in detail["evidence_events"]} == set(range(1, 16))


def test_port_scan_not_below_threshold(db):
    flows = [_flow("203.0.113.9", port) for port in range(1, 15)]  # 14 ports
    result = ingest_events(flows)
    assert "PORT_SCAN" not in _fired(result)


def test_port_scan_per_source_isolation(db):
    flows = (
        [_flow("203.0.113.9", port) for port in range(1, 16)]
        + [_flow("203.0.113.10", port) for port in range(100, 115)]
    )
    result = ingest_events(flows)
    ips = {a["source_ip"] for a in _alerts_for(result, "PORT_SCAN")}
    assert ips == {"203.0.113.9", "203.0.113.10"}


def test_port_scan_ignores_suricata_alert_events(db):
    """Port-scan detection is flow-only; IDS alert records do not count."""
    alerts = [
        _event(
            "suricata_alert",
            source_ip="203.0.113.9",
            dest_ip="192.0.2.1",
            src_port=40000,
            dest_port=port,
            proto="TCP",
            signature="ET SCAN test",
            signature_id=2023001,
            category="attempted-recon",
        )
        for port in range(1, 16)
    ]
    result = ingest_events(alerts)
    assert "PORT_SCAN" not in _fired(result)
    assert "SURICATA_ALERT" in _fired(result)


# --------------------------------------------------------------------------- #
# PAM_AUTH_FAILURE_BURST (T1110)
# --------------------------------------------------------------------------- #


def test_pam_auth_failure_burst_fires(db):
    result = ingest_events([_pam_failure("carol") for _ in range(5)])

    alerts = _alerts_for(result, "PAM_AUTH_FAILURE_BURST")
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["source_ip"] == "-"
    assert alert["category"] == "carol"
    assert alert["event_count"] == 5

    detail = get_alert_detail(alert["id"])
    assert len(detail["evidence_events"]) == 5
    assert all(e["event_type"] == "pam_auth_failed" for e in detail["evidence_events"])
    assert all("sudo" not in e["raw_message"] for e in detail["evidence_events"])


def test_pam_auth_failure_burst_not_below_threshold(db):
    result = ingest_events([_pam_failure("carol") for _ in range(4)])
    assert "PAM_AUTH_FAILURE_BURST" not in _fired(result)


def test_pam_auth_failure_burst_per_account_isolation(db):
    result = ingest_events(
        [_pam_failure("carol") for _ in range(5)]
        + [_pam_failure("dave") for _ in range(5)]
    )
    by_account = {a["category"]: a for a in _alerts_for(result, "PAM_AUTH_FAILURE_BURST")}
    assert set(by_account) == {"carol", "dave"}
    for account, alert in by_account.items():
        detail = get_alert_detail(alert["id"])
        assert {e["username"] for e in detail["evidence_events"]} == {account}


def test_sudo_and_non_sudo_pam_rules_are_disjoint(db):
    """Sudo failures belong to SUDO_ABUSE; other PAM failures to the burst rule."""
    sudo = ingest_events([_sudo_failure("root") for _ in range(5)])
    assert _fired(sudo) == {"SUDO_ABUSE"}

    pam = ingest_events([_pam_failure("carol") for _ in range(5)])
    assert _fired(pam) == {"PAM_AUTH_FAILURE_BURST"}


# --------------------------------------------------------------------------- #
# Cross-rule + retention integration
# --------------------------------------------------------------------------- #


def test_ssh_brute_force_is_unaffected_by_new_rules(db):
    ssh = [
        _event(
            "ssh_login_failed",
            username="root",
            source_ip="203.0.113.10",
            raw_message=(
                f"Failed password for root from 203.0.113.10 port {4000 + i} ssh2"
            ),
        )
        for i in range(5)
    ]
    result = ingest_events(ssh)
    assert _fired(result) == {"SSH_BRUTE_FORCE"}


def test_journal_useradd_event_creates_user_and_fires(db):
    """The journal collector normalizes useradd into a ``user_created`` event."""
    from backend.app import collector

    now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    record = {
        "__CURSOR": "c-useradd",
        "__REALTIME_TIMESTAMP": str(now_us),
        "_HOSTNAME": "lab-host",
        "MESSAGE": (
            "new user: name=evil, UID=1001, GID=1001, "
            "home=/home/evil, shell=/bin/bash"
        ),
    }
    event = collector.parse_journal_record(record)
    assert event is not None
    assert event["event_type"] == "user_created"
    assert event["username"] == "evil"
    assert event["severity"] == "medium"

    result = ingest_events([event])
    alerts = _alerts_for(result, "NEW_USER_CREATED")
    assert len(alerts) == 1
    assert alerts[0]["category"] == "evil"


def test_journal_groupadd_is_not_a_user_creation(db):
    from backend.app import collector

    now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    record = {
        "__CURSOR": "c-groupadd",
        "__REALTIME_TIMESTAMP": str(now_us),
        "_HOSTNAME": "lab-host",
        "MESSAGE": "new group: name=staff, GID=1001",
    }
    assert collector.parse_journal_record(record) is None


def test_registry_evidence_protects_new_rule_events(db):
    """Retention protection uses the same evidence spec as the alert detail."""
    triggered = (
        datetime.now(timezone.utc) - timedelta(days=2)
    ).isoformat(timespec="seconds")
    evidence_ts = (
        datetime.fromisoformat(triggered) - timedelta(minutes=2)
    ).isoformat(timespec="seconds")

    with _connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO events (
                timestamp, host, event_type, username, source_ip, severity,
                raw_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_ts,
                "lab-host",
                "pam_auth_failed",
                "alice",
                None,
                "high",
                "pam_unix(sudo:auth): authentication failure; user=alice",
            ),
        )
        event_id = cursor.lastrowid
        conn.execute(
            """
            INSERT INTO alerts (
                created_at, rule_id, title, severity, source_ip, description,
                event_count, status, last_triggered_at, category
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
            """,
            (
                triggered,
                "SUDO_ABUSE",
                "Repeated sudo authentication failures",
                "high",
                "-",
                "test",
                3,
                triggered,
                "alice",
            ),
        )

        protected = _protected_event_ids(conn)

    assert event_id in protected