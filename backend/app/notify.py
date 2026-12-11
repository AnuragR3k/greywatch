"""Outbound alert delivery for Greywatch (webhooks and email).

Design
------

Delivery is built on a durable **outbox**:

* ``enqueue_for_alerts`` is called from the alert-creating transaction in
  :mod:`backend.app.siem`.  For every matching, enabled target it inserts one
  ``notification_outbox`` row and one ``notification_deliveries`` row on the
  *same connection*.  Ingestion therefore never waits on a network target and a
  crash can never lose an alert: if the alert commits, the queue row commits
  with it.
* A background worker (:class:`OutboxWorker`) drains due deliveries
  asynchronously.  It can also be driven synchronously by tests or the admin
  "send test" endpoint via :func:`drain_once`.

Reliability contract:

* **At-least-once.**  A delivery stays ``pending`` until a target acknowledges
  it; the stable ``idempotency_key`` in the payload lets receivers deduplicate
  the small duplicate window that at-least-once implies.
* **Bounded retries.**  Failures back off exponentially up to
  ``max_attempts`` and are then moved to the dead-letter state ``failed``.
* **Slow/down targets never block ingest.**  Everything on the ingest path is a
  local INSERT.

Transports:

* :class:`WebhookTransport` posts the JSON envelope with ``httpx`` and explicit
  timeouts.  When a target has a secret it adds an
  ``X-Greywatch-Signature: sha256=<hmac>`` header.
* :class:`EmailTransport` uses the stdlib ``smtplib`` with an explicit TLS
  mode.  Credentials are read from the environment only, never from the DB.
  Email deliveries are batched into a digest so a brute-force burst produces a
  handful of messages instead of one per event.

Secrets stored on a target row are never returned by the admin API; callers
only see ``has_secret``.  SMTP credentials are never persisted at all.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import smtplib
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import egress, intel, secret_box

logger = logging.getLogger("greywatch.notify")

#: Payload schema version. Receivers should branch on this.
SCHEMA_VERSION = 1

#: Envelope event name for a newly raised alert.
ALERT_EVENT = "alert.created"

#: Payload event name for the admin "send test" path.
TEST_EVENT = "notification.test"

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

TARGET_TYPES = ("webhook", "email")
MIN_SEVERITIES = ("low", "medium", "high")

DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_BACKOFF_SECONDS = 2.0
DEFAULT_BACKOFF_FACTOR = 2.0
DEFAULT_MAX_BACKOFF_SECONDS = 300.0
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_DIGEST_SECONDS = 300
DEFAULT_POLL_SECONDS = 15.0
DEFAULT_SMTP_PORT = 587

#: Webhook timeout is deliberately short: the outbox exists so a slow receiver
#: is retried later rather than holding a worker thread.
MAX_WEBHOOK_BODY_BYTES = 256 * 1024

__all__ = [
    "DeliveryConfig",
    "SmtpConfig",
    "NotificationTarget",
    "DeliveryResult",
    "WebhookTransport",
    "EmailTransport",
    "DrainStats",
    "OutboxWorker",
    "enqueue_for_alerts",
    "drain_once",
    "send_test",
    "list_targets",
    "get_target",
    "create_target",
    "update_target",
    "delete_target",
    "list_deliveries",
    "start_worker",
    "stop_worker",
    "build_signature",
]


# --------------------------------------------------------------------------- #
# Environment helpers (fail safe, never raise on bad config)
# --------------------------------------------------------------------------- #


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    if value is None:
        return default
    value = value.strip()
    return value or default


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning("ignoring non-integer %s=%r; using %s", name, raw, default)
        return default


def _env_float(name: str, default: float) -> float:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        logger.warning("ignoring non-numeric %s=%r; using %s", name, raw, default)
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    return raw.lower() not in ("0", "false", "no", "off", "")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime | None = None) -> str:
    return (moment or _utc_now()).astimezone(timezone.utc).isoformat(timespec="seconds")


def _coerce_now(now: datetime | str | None) -> datetime:
    if now is None:
        return _utc_now()
    if isinstance(now, str):
        return datetime.fromisoformat(now)
    return now


def _db_path() -> Path:
    # Imported lazily to avoid a circular import: siem imports notify inside the
    # ingest path.
    from .siem import DEFAULT_DB_PATH

    return Path(os.environ.get("GREYWATCH_DB", str(DEFAULT_DB_PATH)))


@contextmanager
def _connect(db_path: str | os.PathLike[str] | None = None):
    """Open a connection with the same discipline as the rest of the app.

    WAL + ``busy_timeout`` + short transactions keep the drainer from fighting
    the ingestion writer for the database lock.
    """
    path = Path(db_path) if db_path is not None else _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path, timeout=5)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    connection.execute("PRAGMA busy_timeout=5000")
    connection.execute("PRAGMA synchronous=NORMAL")
    connection.execute("PRAGMA foreign_keys=ON")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class SmtpConfig:
    """SMTP settings. Credentials come from the environment only."""

    host: str | None = None
    port: int = DEFAULT_SMTP_PORT
    tls: str = "starttls"  # 'starttls' | 'ssl' | 'none'
    username: str | None = None
    password: str | None = None
    from_addr: str | None = None
    timeout: float = 10.0

    @property
    def configured(self) -> bool:
        return bool(self.host and self.from_addr)

    @classmethod
    def from_env(cls) -> "SmtpConfig":
        tls = (_env("GREYWATCH_SMTP_TLS", "starttls") or "starttls").lower()
        if tls not in ("starttls", "ssl", "none"):
            logger.warning("invalid GREYWATCH_SMTP_TLS=%r; using starttls", tls)
            tls = "starttls"
        return cls(
            host=_env("GREYWATCH_SMTP_HOST"),
            port=_env_int("GREYWATCH_SMTP_PORT", DEFAULT_SMTP_PORT),
            tls=tls,
            username=_env("GREYWATCH_SMTP_USERNAME"),
            # Deliberately not stripped: passwords may contain meaningful spaces.
            password=os.environ.get("GREYWATCH_SMTP_PASSWORD") or None,
            from_addr=_env("GREYWATCH_SMTP_FROM"),
            timeout=_env_float("GREYWATCH_SMTP_TIMEOUT", 10.0),
        )


@dataclass(slots=True)
class DeliveryConfig:
    """Delivery tuning plus env-only (single-host) configuration."""

    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    backoff_seconds: float = DEFAULT_BACKOFF_SECONDS
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR
    max_backoff_seconds: float = DEFAULT_MAX_BACKOFF_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    digest_seconds: int = DEFAULT_DIGEST_SECONDS

    #: Env-only webhook mode: used when no DB targets are configured.
    webhook_url: str | None = None
    webhook_secret: str | None = None

    #: Env-only email mode: from/to alongside the SMTP settings.
    email_to: list[str] = field(default_factory=list)
    email_from: str | None = None
    smtp: SmtpConfig = field(default_factory=SmtpConfig)

    @classmethod
    def from_env(cls) -> "DeliveryConfig":
        smtp = SmtpConfig.from_env()
        email_to = [
            address.strip()
            for address in (_env("GREYWATCH_SMTP_TO") or "").split(",")
            if address.strip()
        ]
        return cls(
            max_attempts=max(1, _env_int("GREYWATCH_NOTIFY_MAX_ATTEMPTS", DEFAULT_MAX_ATTEMPTS)),
            backoff_seconds=max(0.0, _env_float("GREYWATCH_NOTIFY_BACKOFF_SECONDS", DEFAULT_BACKOFF_SECONDS)),
            backoff_factor=max(1.0, _env_float("GREYWATCH_NOTIFY_BACKOFF_FACTOR", DEFAULT_BACKOFF_FACTOR)),
            max_backoff_seconds=max(0.0, _env_float("GREYWATCH_NOTIFY_MAX_BACKOFF_SECONDS", DEFAULT_MAX_BACKOFF_SECONDS)),
            timeout_seconds=max(0.1, _env_float("GREYWATCH_NOTIFY_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)),
            digest_seconds=max(0, _env_int("GREYWATCH_NOTIFY_DIGEST_SECONDS", DEFAULT_DIGEST_SECONDS)),
            webhook_url=_env("GREYWATCH_WEBHOOK_URL"),
            webhook_secret=_env("GREYWATCH_WEBHOOK_SECRET"),
            email_to=email_to,
            email_from=_env("GREYWATCH_SMTP_FROM"),
            smtp=smtp,
        )


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class NotificationTarget:
    id: int
    name: str
    type: str
    enabled: bool
    min_severity: str
    rule_ids: list[str] | None
    webhook_url: str | None
    webhook_secret: str | None
    email_to: list[str] | None
    email_from: str | None
    digest_seconds: int | None
    created_at: str
    updated_at: str
    #: True when a stored secret exists but cannot be decrypted (wrong key).
    secret_error: bool = False

    def matches(self, alert: Mapping[str, Any]) -> bool:
        """Return True when ``alert`` should be delivered to this target."""
        if not self.enabled:
            return False
        severity = str(alert.get("severity") or "low").lower()
        if SEVERITY_RANK.get(severity, 1) < SEVERITY_RANK.get(self.min_severity, 1):
            return False
        if self.rule_ids is not None:
            rule_id = alert.get("rule_id")
            if rule_id not in self.rule_ids:
                return False
        return True

    def public(self) -> dict[str, Any]:
        """Admin representation. Never includes a secret."""
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "enabled": self.enabled,
            "min_severity": self.min_severity,
            "rule_ids": self.rule_ids,
            "webhook": {
                "url": self.webhook_url,
                "has_secret": bool(self.webhook_secret) or self.secret_error,
            },
            "email": {
                "to": self.email_to or [],
                "from": self.email_from,
            },
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _row_to_target(row: sqlite3.Row) -> NotificationTarget:
    rule_ids = json.loads(row["rule_ids"]) if row["rule_ids"] else None
    email_to = json.loads(row["email_to"]) if row["email_to"] else None
    secret_error = False
    try:
        webhook_secret = secret_box.decrypt(row["webhook_secret"])
    except secret_box.SecretBoxError:
        logger.error("notification target %s: stored webhook secret cannot be decrypted", row["id"])
        webhook_secret, secret_error = None, True
    return NotificationTarget(
        id=row["id"],
        name=row["name"],
        type=row["type"],
        enabled=bool(row["enabled"]),
        min_severity=row["min_severity"],
        rule_ids=rule_ids,
        webhook_url=row["webhook_url"],
        webhook_secret=webhook_secret,
        email_to=email_to,
        email_from=row["email_from"],
        digest_seconds=row["digest_seconds"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        secret_error=secret_error,
    )


# --------------------------------------------------------------------------- #
# Transports
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class DeliveryResult:
    ok: bool
    response_code: int | None = None
    error: str | None = None


WebhookSender = Callable[[str, bytes, Mapping[str, str]], tuple[int | None, str | None]]
EmailSender = Callable[[EmailMessage], None]


def build_signature(secret: str, body: bytes) -> str:
    """Return the ``X-Greywatch-Signature`` header value for ``body``."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


class WebhookTransport:
    """HTTP POST transport. ``sender`` is injectable for hermetic tests."""

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        sender: WebhookSender | None = None,
    ) -> None:
        self.timeout = timeout
        self._sender = sender

    def send(
        self,
        target: NotificationTarget,
        payload: Mapping[str, Any],
        *,
        idempotency_key: str,
    ) -> DeliveryResult:
        if not target.webhook_url:
            return DeliveryResult(False, None, "webhook url is not configured")
        if target.secret_error:
            return DeliveryResult(
                False, None, "webhook secret cannot be decrypted; check GREYWATCH_SECRET_KEY"
            )

        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_WEBHOOK_BODY_BYTES:
            return DeliveryResult(False, None, "payload exceeds maximum webhook size")

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Greywatch-Notify/1",
            "X-Greywatch-Event": str(payload.get("event") or ALERT_EVENT),
            "X-Greywatch-Delivery": idempotency_key,
        }
        if target.webhook_secret:
            headers["X-Greywatch-Signature"] = build_signature(target.webhook_secret, body)

        try:
            if self._sender is not None:
                status, error = self._sender(target.webhook_url, body, headers)
            else:
                status, error = self._send_httpx(target.webhook_url, body, headers)
        except Exception as exc:  # transport must never leak an exception inward
            return DeliveryResult(False, None, f"{type(exc).__name__}: {exc}")

        ok = status is not None and 200 <= int(status) < 300
        return DeliveryResult(ok=ok, response_code=status, error=None if ok else error or f"HTTP {status}")

    def _send_httpx(
        self, url: str, body: bytes, headers: Mapping[str, str]
    ) -> tuple[int | None, str | None]:
        import httpx

        # Re-validate and pin the connection to a vetted public address so a
        # stored target (or a DNS answer that changed since it was saved)
        # cannot be used to reach internal services. See ``egress``.
        try:
            pinned_url, host_header, sni = egress.pinned_request_parts(url)
        except egress.UnsafeURLError as exc:
            return None, f"blocked: {exc}"
        send_headers = {**headers, "Host": host_header}
        extensions = {"sni_hostname": sni} if sni else None
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
                response = client.post(
                    pinned_url, content=body, headers=send_headers, extensions=extensions
                )
        except httpx.TimeoutException as exc:
            return None, f"timeout: {exc}"
        except httpx.HTTPError as exc:
            return None, f"{type(exc).__name__}: {exc}"
        return response.status_code, None


class EmailTransport:
    """SMTP transport with digest batching. No network when ``sender`` is set."""

    def __init__(self, smtp: SmtpConfig, *, sender: EmailSender | None = None) -> None:
        self.smtp = smtp
        self._sender = sender

    @property
    def configured(self) -> bool:
        return self.smtp.configured

    def send_digest(
        self,
        target: NotificationTarget,
        alerts: Iterable[Mapping[str, Any]],
        *,
        idempotency_key: str,
    ) -> DeliveryResult:
        alerts = list(alerts)
        if not self.configured:
            return DeliveryResult(False, None, "smtp is not configured")
        recipient = list(target.email_to or [])
        if not recipient:
            return DeliveryResult(False, None, "email target has no recipients")
        sender_addr = target.email_from or self.smtp.from_addr
        if not sender_addr:
            return DeliveryResult(False, None, "email target has no sender")

        message = EmailMessage()
        message["From"] = sender_addr
        message["To"] = ", ".join(recipient)
        if len(alerts) == 1:
            message["Subject"] = f"[Greywatch] {alerts[0].get('title') or 'Alert'}"
        else:
            message["Subject"] = f"[Greywatch] {len(alerts)} new alerts"
        message["X-Greywatch-Delivery"] = idempotency_key
        message.set_content(self._render(alerts))

        try:
            if self._sender is not None:
                self._sender(message)
            else:
                self._send_smtp(message)
        except Exception as exc:
            return DeliveryResult(False, None, f"{type(exc).__name__}: {exc}")
        return DeliveryResult(True, None, None)

    @staticmethod
    def _render(alerts: list[Mapping[str, Any]]) -> str:
        lines = [
            f"{len(alerts)} Greywatch alert(s) at {_iso()}",
            "",
        ]
        for alert in alerts:
            lines.append(
                f"- [{str(alert.get('severity', '?')).upper()}] "
                f"{alert.get('title') or 'Alert'}"
            )
            lines.append(f"  rule: {alert.get('rule_id')}")
            lines.append(f"  source: {alert.get('source_ip') or 'n/a'}")
            lines.append(f"  time: {alert.get('created_at')}")
            description = alert.get("description")
            if description:
                lines.append(f"  {description}")
            lines.append("")
        lines.append("-- Greywatch")
        return "\n".join(lines)

    def _send_smtp(self, message: EmailMessage) -> None:
        smtp = self.smtp
        assert smtp.host is not None
        if smtp.tls == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(
                smtp.host, smtp.port, timeout=smtp.timeout
            )
        else:
            server = smtplib.SMTP(smtp.host, smtp.port, timeout=smtp.timeout)
        try:
            server.ehlo()
            if smtp.tls == "starttls":
                server.starttls()
                server.ehlo()
            if smtp.username:
                server.login(smtp.username, smtp.password or "")
            server.send_message(message)
        finally:
            try:
                server.quit()
            except Exception:  # pragma: no cover - best effort
                pass


# --------------------------------------------------------------------------- #
# Payload building
# --------------------------------------------------------------------------- #


def _idempotency_key(alert_id: int | None, target_id: int) -> str:
    if alert_id is None:
        return f"test-target-{target_id}-{_iso()}"
    return f"alert-{alert_id}-target-{target_id}"


def _alert_snapshot(alert: Mapping[str, Any]) -> dict[str, Any]:
    keys = (
        "id",
        "rule_id",
        "title",
        "severity",
        "source_ip",
        "dest_ip",
        "description",
        "event_count",
        "status",
        "created_at",
        "last_triggered_at",
    )
    snapshot = {key: alert.get(key) for key in keys}
    # Where the source is, who owns it, and whether it is on a blocklist, so a
    # receiver (chat, ticketing, SOAR) can triage without calling back.
    try:
        snapshot["source_intel"] = intel.compact(alert.get("source_ip"))
    except Exception:  # pragma: no cover - enrichment must never block delivery
        logger.exception("intel enrichment failed for alert %s", alert.get("id"))
        snapshot["source_intel"] = None
    return snapshot


def _build_payload(
    alert: Mapping[str, Any],
    target: NotificationTarget,
    idempotency_key: str,
    *,
    event: str = ALERT_EVENT,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "event": event,
        "idempotency_key": idempotency_key,
        "target_id": target.id,
        "alert": _alert_snapshot(alert),
    }


# --------------------------------------------------------------------------- #
# Enqueue (called from the alert-creating transaction)
# --------------------------------------------------------------------------- #


def _tables_available(connection: sqlite3.Connection) -> bool:
    """Return False on databases that predate migration v5.

    Legacy ``initialize_database()`` databases have no notification tables; the
    ingest hook must be a harmless no-op there.
    """
    try:
        connection.execute("SELECT 1 FROM notification_targets LIMIT 1").fetchone()
        connection.execute("SELECT 1 FROM notification_outbox LIMIT 1").fetchone()
        return True
    except sqlite3.OperationalError:
        return False


def _load_targets(
    connection: sqlite3.Connection, *, enabled_only: bool = False
) -> list[NotificationTarget]:
    sql = "SELECT * FROM notification_targets"
    if enabled_only:
        sql += " WHERE enabled = 1"
    sql += " ORDER BY id"
    return [_row_to_target(row) for row in connection.execute(sql).fetchall()]


def _ensure_env_targets(
    connection: sqlite3.Connection, config: DeliveryConfig, now_iso: str
) -> None:
    """Auto-provision env-only targets when no DB target exists.

    Single-host users can turn delivery on with ``GREYWATCH_WEBHOOK_URL`` (and
    optionally SMTP vars) without touching the admin API.  If any DB target is
    configured, the DB is authoritative and the env target is ignored.
    """
    count = connection.execute(
        "SELECT COUNT(*) AS total FROM notification_targets"
    ).fetchone()["total"]
    if count:
        return

    def _insert(name: str, type_: str, columns: dict[str, Any]) -> None:
        fields = {
            "name": name,
            "type": type_,
            "enabled": 1,
            "min_severity": "low",
            "rule_ids": None,
            "webhook_url": None,
            "webhook_secret": None,
            "email_to": None,
            "email_from": None,
            "digest_seconds": None,
            "created_at": now_iso,
            "updated_at": now_iso,
            **columns,
        }
        placeholders = ", ".join("?" for _ in fields)
        connection.execute(
            f"INSERT OR IGNORE INTO notification_targets "
            f"({', '.join(fields)}) VALUES ({placeholders})",
            tuple(fields.values()),
        )

    if config.webhook_url:
        _insert(
            "env-webhook",
            "webhook",
            {
                "webhook_url": config.webhook_url,
                "webhook_secret": secret_box.encrypt(config.webhook_secret),
            },
        )
    if config.smtp.configured and config.email_to:
        _insert(
            "env-email",
            "email",
            {
                "email_to": json.dumps(config.email_to),
                "email_from": config.email_from or config.smtp.from_addr,
            },
        )


def enqueue_for_alerts(
    connection: sqlite3.Connection,
    alerts: Iterable[Mapping[str, Any]],
    *,
    config: DeliveryConfig | None = None,
) -> int:
    """Queue one delivery per (new alert, matching target) on ``connection``.

    Must be called inside the alert-creating transaction.  Returns the number of
    deliveries queued.  A no-op on a database without the v5 tables.
    """
    alert_list = list(alerts)
    if not alert_list:
        return 0
    if not _tables_available(connection):
        return 0

    config = config or DeliveryConfig.from_env()
    now_iso = _iso()
    _ensure_env_targets(connection, config, now_iso)
    targets = _load_targets(connection, enabled_only=True)
    if not targets:
        return 0

    queued = 0
    now_dt = _utc_now()
    for alert in alert_list:
        alert_id = alert.get("id")
        for target in targets:
            if not target.matches(alert):
                continue
            key = _idempotency_key(alert_id, target.id)
            payload = json.dumps(
                _build_payload(alert, target, key),
                sort_keys=True,
                separators=(",", ":"),
            )
            next_attempt_at = None
            if target.type == "email":
                digest = (
                    target.digest_seconds
                    if target.digest_seconds is not None
                    else config.digest_seconds
                )
                if digest and digest > 0:
                    next_attempt_at = _iso(now_dt + timedelta(seconds=digest))
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO notification_outbox (
                    alert_id, target_id, payload, next_attempt_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (alert_id, target.id, payload, next_attempt_at, now_iso, now_iso),
            )
            if cursor.rowcount != 1:
                # Already queued for this (alert,target): at-least-once contract
                # is preserved without duplicating on re-evaluation.
                continue
            connection.execute(
                """
                INSERT INTO notification_deliveries (
                    outbox_id, target_id, alert_id, status, attempts,
                    created_at, updated_at
                ) VALUES (?, ?, ?, 'pending', 0, ?, ?)
                """,
                (cursor.lastrowid, target.id, alert_id, now_iso, now_iso),
            )
            queued += 1
    return queued


# --------------------------------------------------------------------------- #
# Drainer
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class DrainStats:
    sent: int = 0
    retried: int = 0
    failed: int = 0
    skipped: int = 0
    emails_sent: int = 0
    webhook_attempts: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "sent": self.sent,
            "retried": self.retried,
            "failed": self.failed,
            "skipped": self.skipped,
            "emails_sent": self.emails_sent,
            "webhook_attempts": self.webhook_attempts,
        }


def _delivery_public(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "target_id": row["target_id"],
        "alert_id": row["alert_id"],
        "status": row["status"],
        "attempts": row["attempts"],
        "response_code": row["response_code"],
        "error": row["error"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _apply_result(
    connection: sqlite3.Connection,
    *,
    delivery_id: int,
    outbox_id: int,
    result: DeliveryResult,
    config: DeliveryConfig,
    now_dt: datetime,
) -> str:
    row = connection.execute(
        "SELECT attempts FROM notification_deliveries WHERE id = ?", (delivery_id,)
    ).fetchone()
    attempts = int(row["attempts"] if row is not None else 0) + 1
    now_iso = _iso(now_dt)

    if result.ok:
        status = "sent"
        next_attempt_at = None
        error = None
    else:
        error = result.error or f"HTTP {result.response_code}"
        if attempts >= config.max_attempts:
            status = "failed"
            next_attempt_at = None
        else:
            status = "pending"
            delay = config.backoff_seconds * (
                config.backoff_factor ** (attempts - 1)
            )
            delay = min(delay, config.max_backoff_seconds)
            next_attempt_at = _iso(now_dt + timedelta(seconds=delay))

    connection.execute(
        """
        UPDATE notification_deliveries
        SET status = ?, attempts = ?, response_code = ?, error = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, attempts, result.response_code, error, now_iso, delivery_id),
    )
    connection.execute(
        "UPDATE notification_outbox SET next_attempt_at = ?, updated_at = ? WHERE id = ?",
        (next_attempt_at, now_iso, outbox_id),
    )
    return status


def _safe_send_webhook(
    transport: WebhookTransport,
    target: NotificationTarget,
    payload: Mapping[str, Any],
    key: str,
) -> DeliveryResult:
    try:
        return transport.send(target, payload, idempotency_key=key)
    except Exception as exc:  # pragma: no cover - transport already guards
        return DeliveryResult(False, None, f"{type(exc).__name__}: {exc}")


def _safe_send_email(
    transport: EmailTransport,
    target: NotificationTarget,
    alerts: list[Mapping[str, Any]],
    key: str,
) -> DeliveryResult:
    try:
        return transport.send_digest(target, alerts, idempotency_key=key)
    except Exception as exc:  # pragma: no cover
        return DeliveryResult(False, None, f"{type(exc).__name__}: {exc}")


def drain_once(
    connection: sqlite3.Connection | None = None,
    *,
    config: DeliveryConfig | None = None,
    transports: Mapping[str, Any] | None = None,
    now: datetime | str | None = None,
    limit: int = 200,
) -> DrainStats:
    """Deliver due outbox rows once.

    ``transports`` may provide ``{"webhook": ..., "email": ...}`` overrides so
    tests and the admin test path never touch the network.
    """
    if connection is None:
        with _connect() as owned:
            return drain_once(
                owned, config=config, transports=transports, now=now, limit=limit
            )

    config = config or DeliveryConfig.from_env()
    now_dt = _coerce_now(now)
    now_iso = _iso(now_dt)
    transports = transports or {}
    webhook_transport = transports.get("webhook") or WebhookTransport(
        timeout=config.timeout_seconds
    )
    email_transport = transports.get("email") or EmailTransport(config.smtp)

    stats = DrainStats()
    due = connection.execute(
        """
        SELECT d.id AS delivery_id, d.outbox_id, d.target_id, d.alert_id,
               d.attempts, o.payload
        FROM notification_deliveries d
        JOIN notification_outbox o ON o.id = d.outbox_id
        WHERE d.status = 'pending'
          AND (o.next_attempt_at IS NULL OR o.next_attempt_at <= ?)
        ORDER BY d.id
        LIMIT ?
        """,
        (now_iso, limit),
    ).fetchall()
    if not due:
        return stats

    targets = {target.id: target for target in _load_targets(connection)}
    email_target_ids: set[int] = set()

    for row in due:
        target = targets.get(row["target_id"])
        if target is None:
            result = DeliveryResult(False, None, "target no longer exists")
            status = _apply_result(
                connection,
                delivery_id=row["delivery_id"],
                outbox_id=row["outbox_id"],
                result=result,
                config=config,
                now_dt=now_dt,
            )
            _tally(stats, status)
            continue
        if not target.enabled:
            result = DeliveryResult(False, None, "target disabled")
            status = _apply_result(
                connection,
                delivery_id=row["delivery_id"],
                outbox_id=row["outbox_id"],
                result=result,
                config=config,
                now_dt=now_dt,
            )
            _tally(stats, status)
            continue

        if target.type == "email":
            if not getattr(email_transport, "configured", True):
                stats.skipped += 1
                continue
            email_target_ids.add(target.id)
            continue

        # Webhook: one attempt per delivery.
        payload = json.loads(row["payload"])
        key = payload.get("idempotency_key") or _idempotency_key(
            row["alert_id"], target.id
        )
        stats.webhook_attempts += 1
        result = _safe_send_webhook(webhook_transport, target, payload, key)
        status = _apply_result(
            connection,
            delivery_id=row["delivery_id"],
            outbox_id=row["outbox_id"],
            result=result,
            config=config,
            now_dt=now_dt,
        )
        _tally(stats, status)

    # Email: batch every pending delivery for the target into one digest.
    for target_id in sorted(email_target_ids):
        target = targets[target_id]
        pending = connection.execute(
            """
            SELECT d.id AS delivery_id, d.outbox_id, o.payload
            FROM notification_deliveries d
            JOIN notification_outbox o ON o.id = d.outbox_id
            WHERE d.status = 'pending' AND d.target_id = ?
            ORDER BY d.id
            """,
            (target_id,),
        ).fetchall()
        if not pending:
            continue
        alerts = [json.loads(row["payload"]).get("alert") or {} for row in pending]
        key = _idempotency_key(None, target_id)
        result = _safe_send_email(email_transport, target, alerts, key)
        for row in pending:
            row_status = _apply_result(
                connection,
                delivery_id=row["delivery_id"],
                outbox_id=row["outbox_id"],
                result=result,
                config=config,
                now_dt=now_dt,
            )
            _tally(stats, row_status)
        if result.ok:
            stats.emails_sent += 1

    return stats


def _tally(stats: DrainStats, status: str) -> None:
    if status == "sent":
        stats.sent += 1
    elif status == "failed":
        stats.failed += 1
    else:
        stats.retried += 1


# --------------------------------------------------------------------------- #
# Admin-facing helpers
# --------------------------------------------------------------------------- #


def list_targets() -> list[dict[str, Any]]:
    with _connect() as connection:
        return [target.public() for target in _load_targets(connection)]


def get_target(target_id: int) -> dict[str, Any] | None:
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM notification_targets WHERE id = ?", (target_id,)
        ).fetchone()
        return _row_to_target(row).public() if row is not None else None


#: Sentinel: an update that does not touch the secret keeps the stored value.
_KEEP_SECRET = object()


def _validate_target_fields(
    *,
    type_: str,
    webhook: Mapping[str, Any] | None,
    email: Mapping[str, Any] | None,
) -> None:
    if type_ == "webhook":
        if not webhook or not webhook.get("url"):
            raise ValueError("webhook.url is required for a webhook target")
        # Raises UnsafeURLError (a ValueError) for SSRF-prone destinations.
        egress.validate_webhook_url(webhook.get("url"))
        secret = webhook.get("secret")
        if secret is not None and secret is not _KEEP_SECRET and not isinstance(secret, str):
            raise ValueError("webhook.secret must be a string")
    elif type_ == "email":
        if not email or not email.get("to"):
            raise ValueError("email.to is required for an email target")
        if not email.get("from"):
            raise ValueError("email.from is required for an email target")
    else:
        raise ValueError("type must be 'webhook' or 'email'")


def create_target(payload: Mapping[str, Any]) -> dict[str, Any]:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    type_ = str(payload.get("type") or "").strip()
    min_severity = str(payload.get("min_severity") or "low").strip()
    if min_severity not in MIN_SEVERITIES:
        raise ValueError("min_severity must be one of low, medium, high")
    webhook = payload.get("webhook") or {}
    email = payload.get("email") or {}
    _validate_target_fields(type_=type_, webhook=webhook, email=email)

    rule_ids = payload.get("rule_ids")
    if rule_ids is not None:
        rule_ids = [str(item) for item in rule_ids]
    now_iso = _iso()
    fields = {
        "name": name,
        "type": type_,
        "enabled": 1 if payload.get("enabled", True) else 0,
        "min_severity": min_severity,
        "rule_ids": json.dumps(rule_ids) if rule_ids is not None else None,
        "webhook_url": str(webhook.get("url")).strip() if type_ == "webhook" else None,
        "webhook_secret": secret_box.encrypt(webhook.get("secret")) if type_ == "webhook" else None,
        "email_to": json.dumps(email.get("to")) if type_ == "email" else None,
        "email_from": email.get("from") if type_ == "email" else None,
        "digest_seconds": payload.get("digest_seconds"),
        "created_at": now_iso,
        "updated_at": now_iso,
    }
    with _connect() as connection:
        try:
            cursor = connection.execute(
                f"INSERT INTO notification_targets ({', '.join(fields)}) "
                f"VALUES ({', '.join('?' for _ in fields)})",
                tuple(fields.values()),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"a notification target named {name!r} already exists") from exc
        row = connection.execute(
            "SELECT * FROM notification_targets WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        return _row_to_target(row).public()


def update_target(target_id: int, payload: Mapping[str, Any]) -> dict[str, Any] | None:
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM notification_targets WHERE id = ?", (target_id,)
        ).fetchone()
        if row is None:
            return None
        current = _row_to_target(row)

        type_ = str(payload.get("type") or current.type)
        webhook = payload.get("webhook")
        email = payload.get("email")
        # Merge partial webhook/email updates with the stored values.
        merged_webhook = {
            "url": current.webhook_url,
            # Keep the stored (encrypted) value as-is unless a new one is sent.
            "secret": _KEEP_SECRET if current.type == "webhook" else None,
        }
        if webhook is not None:
            if "url" in webhook:
                merged_webhook["url"] = webhook.get("url")
            if "secret" in webhook:
                merged_webhook["secret"] = webhook.get("secret")
        merged_email = {
            "to": current.email_to,
            "from": current.email_from,
        }
        if email is not None:
            if "to" in email:
                merged_email["to"] = email.get("to")
            if "from" in email:
                merged_email["from"] = email.get("from")

        effective_webhook = merged_webhook if type_ == "webhook" else None
        effective_email = merged_email if type_ == "email" else None
        _validate_target_fields(
            type_=type_, webhook=effective_webhook, email=effective_email
        )

        updates: dict[str, Any] = {"updated_at": _iso()}
        if "name" in payload:
            name = str(payload.get("name") or "").strip()
            if not name:
                raise ValueError("name must not be empty")
            updates["name"] = name
        if "enabled" in payload:
            updates["enabled"] = 1 if payload.get("enabled") else 0
        if "min_severity" in payload:
            min_severity = str(payload.get("min_severity"))
            if min_severity not in MIN_SEVERITIES:
                raise ValueError("min_severity must be one of low, medium, high")
            updates["min_severity"] = min_severity
        if "rule_ids" in payload:
            rule_ids = payload.get("rule_ids")
            updates["rule_ids"] = (
                json.dumps([str(item) for item in rule_ids])
                if rule_ids is not None
                else None
            )
        if "digest_seconds" in payload:
            updates["digest_seconds"] = payload.get("digest_seconds")
        if "type" in payload:
            updates["type"] = type_
        if type_ == "webhook":
            updates["webhook_url"] = str(effective_webhook["url"]).strip()
            secret = effective_webhook["secret"]
            if secret is _KEEP_SECRET:
                updates["webhook_secret"] = row["webhook_secret"]
            else:
                updates["webhook_secret"] = secret_box.encrypt(secret)
            updates["email_to"] = None
            updates["email_from"] = None
        else:
            updates["email_to"] = json.dumps(effective_email["to"])
            updates["email_from"] = effective_email["from"]
            updates["webhook_url"] = None
            updates["webhook_secret"] = None

        try:
            connection.execute(
                f"UPDATE notification_targets SET "
                f"{', '.join(f'{column} = ?' for column in updates)} WHERE id = ?",
                (*updates.values(), target_id),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("a notification target with that name already exists") from exc
        row = connection.execute(
            "SELECT * FROM notification_targets WHERE id = ?", (target_id,)
        ).fetchone()
        return _row_to_target(row).public()


def delete_target(target_id: int) -> bool:
    with _connect() as connection:
        cursor = connection.execute(
            "DELETE FROM notification_targets WHERE id = ?", (target_id,)
        )
        return cursor.rowcount > 0


def list_deliveries(
    target_id: int, *, limit: int = 50, offset: int = 0
) -> dict[str, Any]:
    with _connect() as connection:
        total = connection.execute(
            "SELECT COUNT(*) AS total FROM notification_deliveries WHERE target_id = ?",
            (target_id,),
        ).fetchone()["total"]
        rows = connection.execute(
            """
            SELECT * FROM notification_deliveries
            WHERE target_id = ?
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            (target_id, limit, offset),
        ).fetchall()
        return {
            "count": len(rows),
            "total": int(total),
            "deliveries": [_delivery_public(row) for row in rows],
        }


def send_test(
    target_id: int,
    *,
    config: DeliveryConfig | None = None,
    transports: Mapping[str, Any] | None = None,
    now: datetime | str | None = None,
) -> dict[str, Any]:
    """Send a synthetic alert to one target synchronously.

    Returns ``{"sent": bool, "delivery": {...}}``.  The delivery row is real and
    shows up in the target's delivery log.
    """
    config = config or DeliveryConfig.from_env()
    now_dt = _coerce_now(now)
    now_iso = _iso(now_dt)
    synthetic_alert = {
        "id": None,
        "rule_id": "GREYWATCH_TEST",
        "title": "Greywatch test notification",
        "severity": "low",
        "source_ip": "127.0.0.1",
        "description": "This is a synthetic test alert from Greywatch.",
        "event_count": 0,
        "status": "test",
        "created_at": now_iso,
        "last_triggered_at": now_iso,
    }

    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM notification_targets WHERE id = ?", (target_id,)
        ).fetchone()
        if row is None:
            raise KeyError(target_id)
        target = _row_to_target(row)
        key = f"test-target-{target.id}-{now_iso}"
        payload = _build_payload(
            synthetic_alert, target, key, event=TEST_EVENT
        )
        cursor = connection.execute(
            """
            INSERT INTO notification_outbox (
                alert_id, target_id, payload, next_attempt_at, created_at, updated_at
            ) VALUES (NULL, ?, ?, ?, ?, ?)
            """,
            (
                target.id,
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                now_iso,
                now_iso,
                now_iso,
            ),
        )
        outbox_id = cursor.lastrowid
        cursor = connection.execute(
            """
            INSERT INTO notification_deliveries (
                outbox_id, target_id, alert_id, status, attempts,
                created_at, updated_at
            ) VALUES (?, ?, NULL, 'pending', 0, ?, ?)
            """,
            (outbox_id, target.id, now_iso, now_iso),
        )
        delivery_id = cursor.lastrowid

        transports = transports or {}
        if target.type == "webhook":
            transport = transports.get("webhook") or WebhookTransport(
                timeout=config.timeout_seconds
            )
            result = _safe_send_webhook(transport, target, payload, key)
            _apply_result(
                connection,
                delivery_id=delivery_id,
                outbox_id=outbox_id,
                result=result,
                config=config,
                now_dt=now_dt,
            )
        else:
            transport = transports.get("email") or EmailTransport(config.smtp)
            if getattr(transport, "configured", True):
                result = _safe_send_email(
                    transport, target, [synthetic_alert], key
                )
                _apply_result(
                    connection,
                    delivery_id=delivery_id,
                    outbox_id=outbox_id,
                    result=result,
                    config=config,
                    now_dt=now_dt,
                )

        final = connection.execute(
            "SELECT * FROM notification_deliveries WHERE id = ?", (delivery_id,)
        ).fetchone()
        return {
            "sent": final["status"] == "sent",
            "delivery": _delivery_public(final),
        }


# --------------------------------------------------------------------------- #
# Background worker
# --------------------------------------------------------------------------- #


class OutboxWorker:
    """Daemon thread that drains the outbox on a fixed interval."""

    def __init__(
        self,
        *,
        interval: float | None = None,
        config_factory: Callable[[], DeliveryConfig] = DeliveryConfig.from_env,
    ) -> None:
        self.interval = (
            interval
            if interval is not None
            else max(1.0, _env_float("GREYWATCH_NOTIFY_POLL_SECONDS", DEFAULT_POLL_SECONDS))
        )
        self._config_factory = config_factory
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="greywatch-notify", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                drain_once(config=self._config_factory())
            except Exception:  # never let the worker die
                logger.exception("notification outbox drain failed")


_worker: OutboxWorker | None = None
_worker_lock = threading.Lock()


def start_worker() -> OutboxWorker | None:
    """Start the process-wide outbox worker unless disabled by env."""
    global _worker
    if not _env_bool("GREYWATCH_NOTIFY_WORKER", True):
        return None
    with _worker_lock:
        if _worker is None:
            _worker = OutboxWorker()
            _worker.start()
        return _worker


def stop_worker() -> None:
    global _worker
    with _worker_lock:
        if _worker is not None:
            _worker.stop()
            _worker = None

def encrypt_legacy_secrets(connection: sqlite3.Connection) -> int:
    """Encrypt any webhook secret still stored as plaintext. Returns the count.

    Databases created before at-rest encryption hold plaintext secrets; this
    upgrades them in place and is a no-op once every value carries the
    ``gwenc:v1:`` prefix.
    """
    rows = connection.execute(
        "SELECT id, webhook_secret FROM notification_targets "
        "WHERE webhook_secret IS NOT NULL AND webhook_secret != ''"
    ).fetchall()
    upgraded = 0
    for row in rows:
        if secret_box.is_encrypted(row["webhook_secret"]):
            continue
        connection.execute(
            "UPDATE notification_targets SET webhook_secret = ? WHERE id = ?",
            (secret_box.encrypt(row["webhook_secret"]), row["id"]),
        )
        upgraded += 1
    return upgraded
