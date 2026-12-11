"""Greywatch detection-rule registry.

This module is the single source of truth for a detection rule's identity,
severity, MITRE ATT&CK mapping, detection threshold/window, incident key, and
**evidence query**.  ``siem.py`` builds both the alert's evidence and the
retention-protection window from the same definition, so adding a rule no
longer means adding another branch inside ``siem.get_alert_detail()``.

Design
------
* A :class:`Rule` is an immutable declaration.  Its ``evidence`` callable turns
  a stored ``alerts`` row into an :class:`EvidenceSpec` — the SQL conditions,
  parameters and time window that select the alert's supporting events.  Both
  ``get_alert_detail()`` (what an analyst sees) and ``_protected_event_ids()``
  (what retention must never delete) execute that one spec, so the two can never
  drift apart.
* ``incident_conditions`` returns the NULL-safe SQL that identifies "the same
  incident" for de-duplication, again from one place.
* The module imports only the standard library, so ``siem.py`` can import it
  without a cycle.  Rule ids, thresholds and windows live here and are
  re-exported from ``siem`` for backwards compatibility.

Adding a rule = define its ``Rule`` (metadata + ``evidence`` + incident key),
register it, and point a detection function in ``siem.evaluate_detections`` at
it.  No branch in ``get_alert_detail`` required.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

# --------------------------------------------------------------------------- #
# Stable rule ids (part of the alert contract)
# --------------------------------------------------------------------------- #

SSH_BRUTE_FORCE_RULE = "SSH_BRUTE_FORCE"
SURICATA_ALERT_RULE = "SURICATA_ALERT"
SUDO_ABUSE_RULE = "SUDO_ABUSE"
NEW_USER_CREATED_RULE = "NEW_USER_CREATED"
SSH_LOGIN_NEW_SOURCE_RULE = "SSH_LOGIN_NEW_SOURCE"
PORT_SCAN_RULE = "PORT_SCAN"
PAM_AUTH_FAILURE_BURST_RULE = "PAM_AUTH_FAILURE_BURST"

#: Prefix of rule ids compiled from Sigma files (see :mod:`backend.app.sigma`).
SIGMA_RULE_PREFIX = "SIGMA_"

#: Synthetic ``alerts.source_ip`` for rules whose incident has no network
#: source (local sudo/PAM/account activity).  Mirrors the traditional syslog
#: convention of ``-`` for an absent field and keeps the ``NOT NULL`` column
#: satisfied without inventing a fake address.  The local account is carried in
#: ``alerts.category`` for these rules.
LOCAL_SOURCE = "-"

# --------------------------------------------------------------------------- #
# Thresholds / windows (single definition; re-exported by ``siem``)
# --------------------------------------------------------------------------- #

# SSH_BRUTE_FORCE: ``BRUTE_FORCE_THRESHOLD`` failures within the window.
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_MINUTES = 5

# SURICATA_ALERT: repeated detections of the same signature + 5-tuple within
# this window aggregate into one open alert.
SURICATA_ALERT_WINDOW_MINUTES = 60

# SUDO_ABUSE: repeated sudo authentication failures, or an unusual burst of
# sudo commands, from one account within the window.
SUDO_FAILURE_THRESHOLD = 3
SUDO_BURST_THRESHOLD = 10
SUDO_WINDOW_MINUTES = 5

# NEW_USER_CREATED: a new local account (useradd/adduser / new-uid event).
NEW_USER_THRESHOLD = 1
NEW_USER_WINDOW_MINUTES = 5

# SSH_LOGIN_NEW_SOURCE: a successful SSH login from a first-seen source IP.
# Evidence is the successful-login window around the triggering event.
SSH_NEW_SOURCE_THRESHOLD = 1
SSH_NEW_SOURCE_WINDOW_MINUTES = 5

# PORT_SCAN: one source hitting many distinct destination ports (Suricata flow
# context) within the window.
PORT_SCAN_THRESHOLD = 15
PORT_SCAN_WINDOW_MINUTES = 5

# PAM_AUTH_FAILURE_BURST: repeated non-sudo PAM authentication failures from one
# account within the window.
PAM_BURST_THRESHOLD = 5
PAM_BURST_WINDOW_MINUTES = 5

#: Columns that identify one Suricata incident.  ``signature``/``signature_id``
#: are the rule identity; the rest are the network 5-tuple.
SURICATA_INCIDENT_COLUMNS = (
    "signature_id",
    "signature",
    "source_ip",
    "dest_ip",
    "src_port",
    "dest_port",
    "proto",
)


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class EvidenceSpec:
    """The SQL that selects one alert's evidence events.

    ``conditions`` are joined with ``AND`` by the caller (which controls the
    projection and ``ORDER BY``), ``params`` bind positionally, and the
    ``window_start``/``window_end`` pair is returned verbatim to API callers.
    """

    conditions: tuple[str, ...]
    params: tuple[Any, ...]
    window_start: str
    window_end: str

    @property
    def where(self) -> str:
        return " AND ".join(self.conditions)


@dataclass(frozen=True)
class Rule:
    """One detection rule's declaration.

    ``threshold`` is the primary firing count; ``burst_threshold`` is an
    optional secondary count for rules that model two signals (e.g. sudo
    failures *and* a command burst).  ``incident_conditions(record)`` returns
    the NULL-safe ``(conditions, values)`` that identify the same open incident;
    ``evidence(alert)`` returns its :class:`EvidenceSpec`.
    """

    id: str
    title: str
    severity: str
    attack_id: str
    threshold: int
    window_minutes: int
    incident_conditions: Callable[[Mapping[str, Any]], tuple[list[str], list[Any]]]
    evidence: Callable[[Mapping[str, Any]], EvidenceSpec]
    burst_threshold: int | None = None
    references: tuple[str, ...] = field(default_factory=tuple)


# --------------------------------------------------------------------------- #
# Time helpers
# --------------------------------------------------------------------------- #


def _parse_utc(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime.

    Stored Greywatch timestamps are already normalized UTC, but parsing is
    lenient (``Z`` suffix allowed, naive values assumed local) so an unexpected
    value degrades gracefully instead of raising inside evidence assembly.
    """
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.astimezone(timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _get(record: Mapping[str, Any], key: str, default: Any = None) -> Any:
    """Read ``key`` from a dict or sqlite3.Row, returning ``default`` if absent.

    ``sqlite3.Row`` supports indexing but not ``.get``; a missing column raises
    ``IndexError`` rather than ``KeyError``.
    """
    try:
        value = record[key]
    except (KeyError, IndexError):
        return default
    return default if value is None else value


def _end_and_start(
    alert: Mapping[str, Any], window_minutes: int
) -> tuple[str, str]:
    """Return ``(start, end)`` ISO strings for a window ending at last trigger.

    ``last_triggered_at`` is preferred and falls back to ``created_at`` for
    alerts migrated from an older schema.
    """
    end = _parse_utc(_get(alert, "last_triggered_at") or _get(alert, "created_at"))
    start = end - timedelta(minutes=window_minutes)
    return _iso(start), _iso(end)


# --------------------------------------------------------------------------- #
# Incident-key helpers
# --------------------------------------------------------------------------- #


def _source_ip_key(record: Mapping[str, Any]) -> tuple[list[str], list[Any]]:
    return ["source_ip = ?"], [record["source_ip"]]


def _local_account_key(record: Mapping[str, Any]) -> tuple[list[str], list[Any]]:
    """Incident key for local rules: the account lives in ``category``.

    The ``alerts`` table has no ``username`` column, so local rules store the
    affected account in ``category`` and use the shared :data:`LOCAL_SOURCE`
    sentinel for ``source_ip``.  ``IS`` keeps the comparison NULL-safe.
    """
    return (
        ["source_ip IS ?", "category IS ?"],
        [record["source_ip"], record["category"]],
    )


def _suricata_incident_conditions(
    record: Mapping[str, Any],
) -> tuple[list[str], list[Any]]:
    """Return the NULL-safe ``WHERE`` conditions + values for an incident key.

    ``category`` participates in the key **only** when the record carries no
    rule identity at all (no ``signature`` and no ``signature_id``).  Without
    that discriminator, unrelated unknown-signature detections that happen to
    share a network 5-tuple would collapse into one alert.  When a rule identity
    is present, ``category`` is not part of the key, so signature-based
    aggregation is unchanged.
    """
    values = [record[column] for column in SURICATA_INCIDENT_COLUMNS]
    conditions = [f"{column} IS ?" for column in SURICATA_INCIDENT_COLUMNS]

    if record["signature"] is None and record["signature_id"] is None:
        conditions.append("category IS ?")
        values.append(record["category"])

    return conditions, values


# --------------------------------------------------------------------------- #
# Evidence builders (one per rule)
# --------------------------------------------------------------------------- #


def _ssh_brute_force_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    start, end = _end_and_start(alert, BRUTE_FORCE_WINDOW_MINUTES)
    return EvidenceSpec(
        conditions=(
            "source_ip = ?",
            "event_type = 'ssh_login_failed'",
            "timestamp >= ?",
            "timestamp <= ?",
        ),
        params=(alert["source_ip"], start, end),
        window_start=start,
        window_end=end,
    )


def _suricata_alert_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    # Evidence covers the alert's full lifetime [created_at, last_triggered_at],
    # not a fixed lookback: Suricata aggregation groups detections over time.
    start = _iso(_parse_utc(_get(alert, "created_at") or _get(alert, "last_triggered_at")))
    end = _iso(_parse_utc(_get(alert, "last_triggered_at") or _get(alert, "created_at")))
    key_conditions, key_values = _suricata_incident_conditions(alert)
    return EvidenceSpec(
        conditions=(
            "event_type = 'suricata_alert'",
            *key_conditions,
            "timestamp >= ?",
            "timestamp <= ?",
        ),
        params=(*key_values, start, end),
        window_start=start,
        window_end=end,
    )


def _sudo_abuse_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    start, end = _end_and_start(alert, SUDO_WINDOW_MINUTES)
    return EvidenceSpec(
        conditions=(
            "username = ?",
            "(event_type = 'sudo_command' "
            "OR (event_type = 'pam_auth_failed' AND raw_message LIKE '%sudo%'))",
            "timestamp >= ?",
            "timestamp <= ?",
        ),
        params=(alert["category"], start, end),
        window_start=start,
        window_end=end,
    )


def _new_user_created_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    start, end = _end_and_start(alert, NEW_USER_WINDOW_MINUTES)
    return EvidenceSpec(
        conditions=(
            "username = ?",
            "event_type = 'user_created'",
            "timestamp >= ?",
            "timestamp <= ?",
        ),
        params=(alert["category"], start, end),
        window_start=start,
        window_end=end,
    )


def _ssh_login_new_source_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    start, end = _end_and_start(alert, SSH_NEW_SOURCE_WINDOW_MINUTES)
    return EvidenceSpec(
        conditions=(
            "source_ip = ?",
            "event_type = 'ssh_login_success'",
            "timestamp >= ?",
            "timestamp <= ?",
        ),
        params=(alert["source_ip"], start, end),
        window_start=start,
        window_end=end,
    )


def _port_scan_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    start, end = _end_and_start(alert, PORT_SCAN_WINDOW_MINUTES)
    return EvidenceSpec(
        conditions=(
            "source_ip = ?",
            "event_type = 'suricata_flow'",
            "timestamp >= ?",
            "timestamp <= ?",
        ),
        params=(alert["source_ip"], start, end),
        window_start=start,
        window_end=end,
    )


def _pam_auth_failure_burst_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    start, end = _end_and_start(alert, PAM_BURST_WINDOW_MINUTES)
    return EvidenceSpec(
        conditions=(
            "username = ?",
            "event_type = 'pam_auth_failed'",
            "raw_message NOT LIKE '%sudo%'",
            "timestamp >= ?",
            "timestamp <= ?",
        ),
        params=(alert["category"], start, end),
        window_start=start,
        window_end=end,
    )


def linked_evidence(alert: Mapping[str, Any]) -> EvidenceSpec:
    """Evidence for rules that link their exact events in ``alert_evidence``.

    Used by Sigma rules (migration v6): their condition cannot be expressed as
    one SQL window, so the matched event ids are recorded when the alert fires.
    """
    start = _iso(_parse_utc(_get(alert, "created_at") or _get(alert, "last_triggered_at")))
    end = _iso(_parse_utc(_get(alert, "last_triggered_at") or _get(alert, "created_at")))
    return EvidenceSpec(
        conditions=("id IN (SELECT event_id FROM alert_evidence WHERE alert_id = ?)",),
        params=(alert["id"],),
        window_start=start,
        window_end=end,
    )


def sigma_incident_conditions(record: Mapping[str, Any]) -> tuple[list[str], list[Any]]:
    """One open Sigma alert per rule and group (source IP, account or host)."""
    return (
        ["source_ip IS ?", "category IS ?"],
        [record["source_ip"], record["category"]],
    )


def _unloaded_sigma_rule(rule_id: str) -> Rule:
    """Stand-in for a Sigma rule that is no longer loaded.

    Alerts outlive rule files: a deleted or now-skipped rule must still show
    (and retention must still protect) the events its alerts linked.
    """
    return Rule(
        id=rule_id,
        title=rule_id,
        severity="medium",
        attack_id="",
        threshold=1,
        window_minutes=0,
        incident_conditions=sigma_incident_conditions,
        evidence=linked_evidence,
    )


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #

_RULES: dict[str, Rule] = {}


def register_rule(rule: Rule) -> Rule:
    """Register ``rule`` and return it (also usable as a decorator)."""
    if rule.id in _RULES:
        raise ValueError(f"duplicate rule id: {rule.id}")
    _RULES[rule.id] = rule
    return rule


def unregister_prefix(prefix: str) -> int:
    """Remove every rule whose id starts with ``prefix`` (Sigma hot reload)."""
    doomed = [rule_id for rule_id in _RULES if rule_id.startswith(prefix)]
    for rule_id in doomed:
        del _RULES[rule_id]
    return len(doomed)


def get_rule(rule_id: str | None) -> Rule | None:
    """Return the registered :class:`Rule` for ``rule_id`` (or ``None``).

    An id with the Sigma prefix that is not currently loaded resolves to a
    linked-evidence stand-in, so its existing alerts keep their evidence.
    """
    if rule_id is None:
        return None
    rule = _RULES.get(rule_id)
    if rule is None and rule_id.startswith(SIGMA_RULE_PREFIX):
        return _unloaded_sigma_rule(rule_id)
    return rule


def all_rules() -> tuple[Rule, ...]:
    """Return every registered rule in registration order."""
    return tuple(_RULES.values())


register_rule(
    Rule(
        id=SSH_BRUTE_FORCE_RULE,
        title="Repeated SSH authentication failures",
        severity="high",
        attack_id="T1110",
        threshold=BRUTE_FORCE_THRESHOLD,
        window_minutes=BRUTE_FORCE_WINDOW_MINUTES,
        incident_conditions=_source_ip_key,
        evidence=_ssh_brute_force_evidence,
        references=(
            "https://attack.mitre.org/techniques/T1110/",
        ),
    )
)

register_rule(
    Rule(
        id=SURICATA_ALERT_RULE,
        title="Suricata IDS alert",
        severity="medium",
        attack_id="T1046",
        threshold=1,
        window_minutes=SURICATA_ALERT_WINDOW_MINUTES,
        incident_conditions=_suricata_incident_conditions,
        evidence=_suricata_alert_evidence,
        references=(
            "https://attack.mitre.org/techniques/T1046/",
        ),
    )
)

register_rule(
    Rule(
        id=SUDO_ABUSE_RULE,
        title="Repeated sudo authentication failures",
        severity="high",
        attack_id="T1548.003",
        threshold=SUDO_FAILURE_THRESHOLD,
        burst_threshold=SUDO_BURST_THRESHOLD,
        window_minutes=SUDO_WINDOW_MINUTES,
        incident_conditions=_local_account_key,
        evidence=_sudo_abuse_evidence,
        references=(
            "https://attack.mitre.org/techniques/T1548/003/",
        ),
    )
)

register_rule(
    Rule(
        id=NEW_USER_CREATED_RULE,
        title="New local user account created",
        severity="medium",
        attack_id="T1136.001",
        threshold=NEW_USER_THRESHOLD,
        window_minutes=NEW_USER_WINDOW_MINUTES,
        incident_conditions=_local_account_key,
        evidence=_new_user_created_evidence,
        references=(
            "https://attack.mitre.org/techniques/T1136/001/",
        ),
    )
)

register_rule(
    Rule(
        id=SSH_LOGIN_NEW_SOURCE_RULE,
        title="SSH login from a first-seen source",
        severity="medium",
        attack_id="T1078",
        threshold=SSH_NEW_SOURCE_THRESHOLD,
        window_minutes=SSH_NEW_SOURCE_WINDOW_MINUTES,
        incident_conditions=_source_ip_key,
        evidence=_ssh_login_new_source_evidence,
        references=(
            "https://attack.mitre.org/techniques/T1078/",
            "https://attack.mitre.org/techniques/T1021/004/",
        ),
    )
)

register_rule(
    Rule(
        id=PORT_SCAN_RULE,
        title="Possible port scan (many destination ports)",
        severity="medium",
        attack_id="T1046",
        threshold=PORT_SCAN_THRESHOLD,
        window_minutes=PORT_SCAN_WINDOW_MINUTES,
        incident_conditions=_source_ip_key,
        evidence=_port_scan_evidence,
        references=(
            "https://attack.mitre.org/techniques/T1046/",
        ),
    )
)

register_rule(
    Rule(
        id=PAM_AUTH_FAILURE_BURST_RULE,
        title="Burst of PAM authentication failures",
        severity="high",
        attack_id="T1110",
        threshold=PAM_BURST_THRESHOLD,
        window_minutes=PAM_BURST_WINDOW_MINUTES,
        incident_conditions=_local_account_key,
        evidence=_pam_auth_failure_burst_evidence,
        references=(
            "https://attack.mitre.org/techniques/T1110/",
        ),
    )
)