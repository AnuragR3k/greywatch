"""Greywatch API entry point."""

import hmac
import ipaddress
import logging
import math
import os
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Callable, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers

logger = logging.getLogger("greywatch.api")

from .siem import (
    acknowledge_incident,
    close_alert,
    count_alerts,
    count_incidents,
    get_alert_detail,
    get_incident,
    ingest_lines,
    list_incidents,
    list_alerts,
    list_events,
    resolve_incident,
    DEFAULT_DB_PATH,
)
from . import collector
from . import suricata
from . import notify
from . import intel, rules, sigma, siem
from .agents import _audit_log
from .migration_state import ensure_database_file_exists, inspect_path, DatabaseState
from .migrations.runner import migrate, MigrationError, MigrationStateError, MigrationConflictError
from .agents import (
    Agent,
    ApiKey,
    ApiKeyWithSecret,
    create_agent,
    get_agent,
    get_agent_by_name,
    list_agents,
    update_agent,
    deactivate_agent,
    create_api_key,
    get_api_key,
    list_api_keys,
    revoke_api_key,
    rotate_api_key,
    authenticate_api_key,
    check_agent_rate_limit,
    require_agent_auth,
    is_agent_request,
    get_audit_log,
    set_event_agent_id,
    KEY_PREFIX,
)

# Maximum HTTP request body size, in bytes. Configurable via the
# ``GREYWATCH_MAX_REQUEST_BYTES`` environment variable; defaults to 1 MiB.
# A value of 0 or negative disables the limit (explicit operator choice).
# Invalid (non-numeric) values fall back to this safe default and never
# silently disable the protection.
MAX_REQUEST_BYTES_DEFAULT = 1024 * 1024  # 1 MiB = 1,048,576 bytes

#: Sentinel distinguishing "no explicit limit passed" (resolve from the
#: environment on every request) from an explicit ``None`` ("disabled").
_UNSET = object()


def get_max_request_bytes() -> int | None:
    """Return the max request-body size in bytes, or ``None`` to disable.

    Reads ``GREYWATCH_MAX_REQUEST_BYTES`` from the environment on every call
    so tests stay hermetic via ``monkeypatch.setenv``.

    * Unset or empty -> ``MAX_REQUEST_BYTES_DEFAULT`` (1 MiB).
    * Positive integer -> that limit.
    * Zero or negative -> ``None`` (limit disabled by explicit operator choice).
    * Non-numeric -> ``MAX_REQUEST_BYTES_DEFAULT`` (safe default; never
      silently disable the protection because configuration parsing failed).
    """
    raw = os.environ.get("GREYWATCH_MAX_REQUEST_BYTES", "")
    if not raw:
        return MAX_REQUEST_BYTES_DEFAULT
    try:
        value = int(raw)
    except ValueError:
        return MAX_REQUEST_BYTES_DEFAULT
    if value <= 0:
        return None
    return value


def _client_peer(scope: dict) -> str:
    """Return the ASGI peer host; client-supplied forwarding headers are never consulted."""
    client = scope.get("client")
    if isinstance(client, (list, tuple)) and len(client) >= 1 and client[0]:
        return str(client[0])
    return "unknown"


def _log_denied_request(
    *,
    reason: str,
    method: str,
    path: str,
    status_code: int,
    peer: str,
) -> None:
    """Emit a structured denial log record.

    Best-effort: logging errors are swallowed so a logging failure can never
    turn a denied request into an allowed one (access control stays fail-closed).
    Never logs credentials, cookies, bodies, or query strings.
    """
    try:
        logger.info(
            "denied_request",
            extra={
                "event": "request_denied",
                "reason": reason,
                "method": method,
                "path": path,
                "status": status_code,
                "peer": peer,
            },
        )
    except Exception:
        pass


def _sanitize_error_message(message: str) -> str:
    """Return a client-safe error message with filesystem paths removed.

    Internal collector error messages may contain filesystem paths (EVE file
    paths, journalctl command paths, journalctl stderr). Replace Unix absolute
    paths with a generic placeholder so API clients do not receive internal
    implementation details. Full details remain available in server-side logs
    (run_loop / _run_cycle log the raw ``result.errors``).
    """
    return re.sub(r"/[^\s\"']+", "[path]", message)


def _sanitize_errors(errors: list[str]) -> list[str]:
    """Return a list of client-safe error messages."""
    return [_sanitize_error_message(e) for e in errors]


def get_api_token() -> str | None:
    """Return the configured API token, or ``None`` when unset or empty.

    This is the single point of truth for the shared-secret token used by both
    the trust boundary (access control) and the rate limiter (client identity
    in token mode). Centralizing token retrieval here prevents the two
    consumers from diverging if the environment variable is ever read
    differently elsewhere.

    * Unset or empty string -> ``None`` (no token configured).
    * Any non-empty value (including whitespace-only) -> that value, returned
      as-is. A whitespace-only token is truthy and enables token mode, but no
      caller can ever authenticate against it because the Bearer path strips
      whitespace from the provided value before comparison -- fail-closed.
    """
    token = os.environ.get("GREYWATCH_API_TOKEN")
    if not token:
        return None
    return token


def get_operator_name() -> str:
    """Return the configured operator display name.

    Greywatch is single-operator: this is a configuration label, not an
    authenticated identity. Reads ``GREYWATCH_OPERATOR_NAME`` on every call so
    tests stay hermetic via ``monkeypatch.setenv``. Unset, empty, or
    whitespace-only falls back to ``"Operator"``.
    """
    return (os.environ.get("GREYWATCH_OPERATOR_NAME") or "").strip() or "Operator"


def get_operator_email() -> str | None:
    """Return the configured operator email, or ``None`` when unset/empty.

    Reads ``GREYWATCH_OPERATOR_EMAIL`` on every call (hermetic under tests). An
    unset or blank value is reported as ``null`` -- there is no user store to
    look one up in.
    """
    return (os.environ.get("GREYWATCH_OPERATOR_EMAIL") or "").strip() or None


def _credentials_match(provided: str, expected: str) -> bool:
    """Constant-time credential comparison tolerant of non-ASCII input.

    ``hmac.compare_digest`` raises ``TypeError`` when handed ``str`` arguments
    containing non-ASCII characters. HTTP header values are decoded as latin-1,
    so a remote client can deliver non-ASCII bytes and a denied request
    previously surfaced as an unhandled 500 instead of a fail-closed 401.
    Comparing UTF-8 *bytes* keeps the comparison constant-time and makes any
    non-matching input simply compare as unequal.
    """
    try:
        return hmac.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        )
    except (AttributeError, UnicodeError):
        return False


class MaxBodySizeMiddleware:
    """ASGI middleware that rejects request bodies exceeding a byte limit.

    The limit is enforced against the *actual bytes received* as they stream
    in through ASGI ``http.request`` messages, not the ``Content-Length``
    header. Missing, malformed, or misleading length headers are therefore
    handled safely: we count real bytes and stop reading as soon as the limit
    is exceeded, so an unbounded body is never buffered.

    When the limit is exceeded, an HTTP ``413 Payload Too Large`` response is
    sent directly and the inner application is never invoked. When the limit
    is not exceeded, the bounded body is replayed to the inner application.
    """

    def __init__(self, app, max_bytes=_UNSET):
        self.app = app
        # When no explicit limit is supplied, the effective limit is resolved
        # from ``GREYWATCH_MAX_REQUEST_BYTES`` on every request (mirroring
        # RateLimitMiddleware's config=None pattern), so a running process
        # honors operator configuration without a code change. Passing an
        # explicit value (including ``None`` for "disabled") pins the limit.
        if max_bytes is _UNSET:
            self._read_env = True
            self.max_bytes = None
        else:
            self._read_env = False
            # A limit of 0 or negative is treated as "disabled" (no limit).
            if max_bytes is not None and max_bytes <= 0:
                max_bytes = None
            self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        max_bytes = get_max_request_bytes() if self._read_env else self.max_bytes
        if scope["type"] != "http" or max_bytes is None:
            await self.app(scope, receive, send)
            return
        received = 0
        chunks: list[bytes] = []

        while True:
            message = await receive()
            message_type = message["type"]
            if message_type == "http.request":
                body = message.get("body", b"")
                received += len(body)
                chunks.append(body)
                if received > max_bytes:
                    _log_denied_request(
                        reason="request_body_too_large",
                        method=scope.get("method", ""),
                        path=scope.get("path", "/"),
                        status_code=413,
                        peer=_client_peer(scope),
                    )
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 413,
                            "headers": [[b"content-type", b"application/json"]],
                        }
                    )
                    await send(
                        {
                            "type": "http.response.body",
                            "body": b'{"detail":"Request body too large"}',
                        }
                    )
                    return
                if not message.get("more_body"):
                    break
            elif message_type == "http.disconnect":
                await self.app(scope, receive, send)
                return
            else:
                await self.app(scope, receive, send)
                return

        full_body = b"".join(chunks)

        async def replay_receive():
            return {
                "type": "http.request",
                "body": full_body,
                "more_body": False,
            }

        await self.app(scope, replay_receive, send)


# --------------------------------------------------------------------------- #
# Configurable API rate limiting (security review F2)
# --------------------------------------------------------------------------- #


@dataclass
class RateLimitConfig:
    """Runtime configuration for the API rate limiter.

    Limits are expressed as requests per minute. The burst capacity for a
    category is ``limit * burst_multiplier``.
    """

    enabled: bool = True
    ingestion: int = 60      # POST /api/v1/events/ingest
    reads: int = 120         # GET /api/v1/events, /alerts, /alerts/{id}, status
    collector: int = 30      # POST /api/v1/journal/collect, /suricata/collect
    alert_close: int = 30    # POST /api/v1/alerts/{id}/close
    burst_multiplier: int = 2


def _parse_positive_int(raw: str | None, default: int) -> int:
    """Parse a positive integer, returning ``default`` on any failure.

    Non-numeric, empty, zero, or negative values all fall back to ``default``
    so that misconfiguration never silently disables protection.
    """
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _parse_bool(raw: str | None, default: bool) -> bool:
    """Parse a boolean environment variable; invalid values fall back to default."""
    if raw is None:
        return default
    v = raw.strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return default


def get_rate_limit_config() -> RateLimitConfig:
    """Return the rate-limiter configuration from the environment.

    Reads on every call so tests stay hermetic via ``monkeypatch.setenv``.
    Invalid values fall back to the documented safe defaults and never
    silently disable rate limiting. Disabling must be an explicit operator
    choice (``GREYWATCH_RATE_LIMIT_ENABLED=0/false/no``).
    """
    return RateLimitConfig(
        enabled=_parse_bool(os.environ.get("GREYWATCH_RATE_LIMIT_ENABLED"), True),
        ingestion=_parse_positive_int(
            os.environ.get("GREYWATCH_RATE_LIMIT_INGESTION"), 60
        ),
        reads=_parse_positive_int(os.environ.get("GREYWATCH_RATE_LIMIT_READS"), 120),
        collector=_parse_positive_int(
            os.environ.get("GREYWATCH_RATE_LIMIT_COLLECTOR"), 30
        ),
        alert_close=_parse_positive_int(
            os.environ.get("GREYWATCH_RATE_LIMIT_ALERT_CLOSE"), 30
        ),
        burst_multiplier=_parse_positive_int(
            os.environ.get("GREYWATCH_RATE_LIMIT_BURST_MULTIPLIER"), 2
        ),
    )


# Category of each protected path, used to select the per-category limit.
_PATH_CATEGORIES: dict[str, str] = {
    "/api/v1/events/ingest": "ingestion",
    "/api/v1/incidents": "reads",
    "/api/v1/journal/collect": "collector",
    "/api/v1/suricata/collect": "collector",
    "/api/v1/rules/reload": "collector",
    "/api/v1/alerts/{alert_id}/close": "alert_close",
}


def _category_for_path(path: str) -> str | None:
    """Return the rate-limit category for a path, or None if it is exempt."""
    if path in PUBLIC_PATHS:
        return None
    if path.startswith("/api/v1/alerts/") and path.endswith("/close"):
        return "alert_close"
    if path.startswith("/api/v1/incidents/") and (
        path.endswith("/acknowledge") or path.endswith("/resolve")
    ):
        return "alert_close"
    return _PATH_CATEGORIES.get(path, "reads")


class RateLimitMiddleware:
    """ASGI middleware that rate limits requests using a token bucket.

    A token bucket is kept per client identity. Each allowed request consumes
    one token; tokens refill at the configured rate (requests per minute).
    When the bucket is empty the request is rejected with HTTP 429 and a
    ``Retry-After`` header.

    The bucket store is bounded by ``max_entries``; when full the least
    recently used entry is evicted so memory growth is capped. The middleware
    never logs, exposes, or returns the shared API token. Client identity is
    derived solely from the ASGI peer (``scope["client"]``) or, in token mode,
    the shared token value itself -- forwarding headers are never consulted.
    """

    def __init__(
        self,
        app,
        config: RateLimitConfig | None = None,
        clock: Callable[[], float] | None = None,
        max_entries: int = 10000,
    ):
        self.app = app
        # ``config`` may be ``None``: in that case configuration is resolved
        # from the environment on every request (used by the shared global
        # app so tests can flip it via conftest). When an explicit config is
        # passed (as focused tests do), it takes precedence.
        self.config = config
        self.clock = clock or time.monotonic
        self._max_entries = max(1, int(max_entries))
        #: bucket key -> [tokens, last_update]
        self._buckets: dict[object, list] = {}

    def _client_key(self, scope, category: str | None) -> object:
        """Derive a rate-limit key from the request, never forwarding headers.

        In token mode (``GREYWATCH_API_TOKEN`` set) authenticated callers get a
        bucket per (token, category) so ingestion/reads/collector/alert_close
        have independent limits. In loopback mode the key is (ip, host,
        category). The raw token is used only as an internal dictionary key and
        is never logged or returned.
        """
        token = get_api_token()
        if token:
            return ("token", token, category)
        client = scope.get("client")
        host = client[0] if client else None
        return ("ip", host or "unknown", category)

    def _limit_for_path(self, path: str, cfg: RateLimitConfig) -> int | None:
        """Return the requests-per-minute limit for a path, or None if exempt."""
        category = _category_for_path(path)
        if category is None:
            return None
        return getattr(cfg, category)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        cfg = self.config or get_rate_limit_config()
        if not cfg.enabled:
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "/")
        limit = self._limit_for_path(path, cfg)
        if limit is None:
            # Public path or otherwise exempt.
            await self.app(scope, receive, send)
            return

        category = _category_for_path(path)
        key = self._client_key(scope, category)
        now = self.clock()
        refill_per_sec = limit / 60.0
        capacity = limit * cfg.burst_multiplier

        tokens, last_update = self._buckets.get(key, [capacity, now])
        elapsed = max(0.0, now - last_update)
        tokens = min(capacity, tokens + elapsed * refill_per_sec)
        last_update = now

        if tokens < 1.0:
            _log_denied_request(
                reason="rate_limit_exceeded",
                method=scope.get("method", ""),
                path=scope.get("path", "/"),
                status_code=429,
                peer=_client_peer(scope),
            )
            retry_after = max(1, math.ceil((1.0 - tokens) / refill_per_sec))
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        [b"content-type", b"application/json"],
                        [b"retry-after", str(retry_after).encode("ascii")],
                    ],
                }
            )
            await send(
                {"type": "http.response.body", "body": b'{"detail":"Rate limit exceeded"}'}
            )
            return

        tokens -= 1.0
        self._buckets[key] = [tokens, last_update]

        # Bound the store: evict the least recently used entry when full.
        if len(self._buckets) > self._max_entries:
            oldest = min(self._buckets.items(), key=lambda kv: kv[1][1])
            del self._buckets[oldest[0]]

        await self.app(scope, receive, send)


# --------------------------------------------------------------------------- #
# Pre-authentication agent-key rate limiting (security review finding M1)
# --------------------------------------------------------------------------- #
#
# The trust boundary runs before RateLimitMiddleware and authenticates agent
# keys itself. A failed agent authentication writes an ``auth_failure`` audit
# row, so without a pre-auth limit an unauthenticated client can grow the
# audit log/WAL and contend for SQLite's single writer simply by sending
# ``gw_*`` credentials. This middleware runs before the trust boundary and
# rejects excess agent-key attempts before authentication or audit writes.
#
# Identity is the ASGI peer unless that peer is a configured trusted proxy.
# Only then are forwarding headers consulted: ``X-Greywatch-Client-IP`` first
# (set by both supplied Caddyfiles in deploy/), then the right-most
# ``X-Forwarded-For`` hop (the only value a correct proxy adds; client-supplied
# values to its left are ignored). Untrusted peers can never spoof the bucket
# key.

PREAUTH_RATE_LIMIT_DEFAULT = 120          # requests/min per client identity
PREAUTH_RATE_BURST_MULTIPLIER_DEFAULT = 2
PREAUTH_RATE_MAX_ENTRIES_DEFAULT = 10000
TRUSTED_PROXIES_DEFAULT = "127.0.0.1/32,::1/128"
PREAUTH_CLIENT_IP_HEADER = "X-Greywatch-Client-IP"


@dataclass
class PreAuthRateLimitConfig:
    """Configuration for the pre-authentication agent-key limiter."""

    enabled: bool = True
    limit: int = PREAUTH_RATE_LIMIT_DEFAULT
    burst_multiplier: int = PREAUTH_RATE_BURST_MULTIPLIER_DEFAULT
    max_entries: int = PREAUTH_RATE_MAX_ENTRIES_DEFAULT


def get_preauth_rate_limit_config() -> PreAuthRateLimitConfig:
    """Return the pre-auth limiter configuration from the environment.

    Read on every request so tests and operators can change it without a code
    change. Invalid numeric values fall back to the documented defaults and
    never silently disable the limiter; disabling must be explicit.
    """
    return PreAuthRateLimitConfig(
        enabled=_parse_bool(
            os.environ.get("GREYWATCH_PREAUTH_RATE_LIMIT_ENABLED"), True
        ),
        limit=_parse_positive_int(
            os.environ.get("GREYWATCH_PREAUTH_RATE_LIMIT"),
            PREAUTH_RATE_LIMIT_DEFAULT,
        ),
        burst_multiplier=_parse_positive_int(
            os.environ.get("GREYWATCH_PREAUTH_RATE_BURST_MULTIPLIER"),
            PREAUTH_RATE_BURST_MULTIPLIER_DEFAULT,
        ),
        max_entries=_parse_positive_int(
            os.environ.get("GREYWATCH_PREAUTH_RATE_MAX_ENTRIES"),
            PREAUTH_RATE_MAX_ENTRIES_DEFAULT,
        ),
    )


@lru_cache(maxsize=8)
def _parse_trusted_proxies(raw: str) -> tuple:
    """Parse a comma/space separated list of trusted proxy CIDRs.

    Invalid entries are ignored (fail-closed: that peer is simply not
    trusted). Bare addresses become /32 or /128 networks.
    """
    networks = []
    for chunk in raw.replace(",", " ").split():
        try:
            networks.append(ipaddress.ip_network(chunk, strict=False))
        except ValueError:
            logger.warning(
                "Ignoring invalid GREYWATCH_TRUSTED_PROXIES entry: %r", chunk
            )
    return tuple(networks)


def get_trusted_proxy_networks() -> tuple:
    """Return the configured trusted-proxy networks (default: loopback)."""
    raw = os.environ.get("GREYWATCH_TRUSTED_PROXIES", TRUSTED_PROXIES_DEFAULT)
    raw = raw.strip()
    if not raw:
        return ()
    return _parse_trusted_proxies(raw)


def _peer_host(scope: dict) -> str:
    """Return the immediate ASGI peer host."""
    client = scope.get("client")
    if isinstance(client, (list, tuple)) and len(client) >= 1 and client[0]:
        return str(client[0])
    return "unknown"


def _normalize_ip(value: str) -> str | None:
    """Normalize an IP, accepting IPv4:port and [IPv6]:port forms."""
    value = value.strip()
    if not value:
        return None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None
        value = value[1:end]
    elif value.count(":") == 1:
        # IPv4 with an optional :port. A bare IPv6 address has multiple colons.
        host, _, port = value.partition(":")
        if port.isdigit():
            value = host
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return None


def _is_trusted_proxy(peer: str) -> bool:
    """Whether forwarding headers from this immediate peer may be trusted."""
    if peer == "testclient":
        # Starlette's TestClient sentinel, treated as loopback elsewhere too.
        return True
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(address in network for network in get_trusted_proxy_networks())


def _client_identity(scope: dict) -> str:
    """Return the rate-limit identity for an agent-key attempt.

    The ASGI peer is authoritative. Forwarding headers are consulted only when
    the peer is a configured trusted proxy. ``X-Greywatch-Client-IP`` is
    preferred; the right-most ``X-Forwarded-For`` hop is the fallback. A
    missing or malformed header falls back to the peer, never to an
    attacker-chosen value.
    """
    peer = _peer_host(scope)
    if not _is_trusted_proxy(peer):
        return _normalize_ip(peer) or peer

    headers = Headers(scope=scope)
    for header_name in (PREAUTH_CLIENT_IP_HEADER, "X-Forwarded-For"):
        values = headers.getlist(header_name)
        if not values:
            continue
        # Right-most value/hop: the one the trusted proxy added.
        candidate = values[-1].split(",")[-1].strip()
        normalized = _normalize_ip(candidate)
        if normalized:
            return normalized
    return _normalize_ip(peer) or peer


def _agent_key_from_headers(headers) -> str:
    """Return the first presented ``gw_*`` agent credential, or ``""``.

    Mirrors the trust boundary's precedence: ``Authorization: Bearer`` first,
    then ``X-API-Key``. Every duplicate header value is inspected.
    """
    for value in headers.getlist("Authorization"):
        if value.lower().startswith("bearer "):
            credential = value[len("Bearer "):].strip()
            if credential.startswith(KEY_PREFIX):
                return credential
    for value in headers.getlist("X-API-Key"):
        credential = value.strip()
        if credential.startswith(KEY_PREFIX):
            return credential
    return ""


class PreAuthAgentRateLimitMiddleware:
    """Rate-limit ``gw_*`` attempts before authentication and audit writes.

    Only requests that present an agent credential are counted. Legacy-token,
    loopback, and dashboard traffic pass through untouched. The bucket store is
    a bounded LRU, so a flood of distinct identities cannot grow memory without
    limit. Rejections are logged but never written to the audit chain.
    """

    def __init__(
        self,
        app,
        config: PreAuthRateLimitConfig | None = None,
        clock: Callable[[], float] | None = None,
    ):
        self.app = app
        self.config = config
        self.clock = clock or time.monotonic
        self._buckets: OrderedDict[str, list[float]] = OrderedDict()
        self._lock = threading.Lock()

    def _evict(self, max_entries: int) -> None:
        while len(self._buckets) > max(1, int(max_entries)):
            self._buckets.popitem(last=False)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        cfg = self.config or get_preauth_rate_limit_config()
        if not cfg.enabled:
            await self.app(scope, receive, send)
            return

        if not _agent_key_from_headers(Headers(scope=scope)):
            await self.app(scope, receive, send)
            return

        identity = _client_identity(scope)
        now = self.clock()
        limit = max(1, cfg.limit)
        refill_per_sec = limit / 60.0
        capacity = float(limit * cfg.burst_multiplier)

        with self._lock:
            bucket = self._buckets.pop(identity, None)
            if bucket is None:
                tokens = capacity
            else:
                tokens = min(
                    capacity,
                    bucket[0] + max(0.0, now - bucket[1]) * refill_per_sec,
                )

            if tokens < 1.0:
                retry_after = max(1, math.ceil((1.0 - tokens) / refill_per_sec))
                _log_denied_request(
                    reason="agent_auth_rate_limit_exceeded",
                    method=scope.get("method", ""),
                    path=scope.get("path", "/"),
                    status_code=429,
                    peer=_client_peer(scope),
                )
                # Keep the bucket (including the refill already accounted for) so
                # repeated rejections cannot reset the window.
                self._buckets[identity] = [tokens, now]
                self._evict(cfg.max_entries)
                await send(
                    {
                        "type": "http.response.start",
                        "status": 429,
                        "headers": [
                            [b"content-type", b"application/json"],
                            [b"retry-after", str(retry_after).encode("ascii")],
                        ],
                    }
                )
                await send(
                    {
                        "type": "http.response.body",
                        "body": b'{"detail":"Agent authentication rate limit exceeded"}',
                    }
                )
                return

            self._buckets[identity] = [tokens - 1.0, now]
            self._evict(cfg.max_entries)

        await self.app(scope, receive, send)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler for database initialization.

    Startup sequence:
    1. Resolve configured database path
    2. Ensure parent directory exists
    3. Safely create database file if necessary (atomic publication)
    4. Inspect migration state
    5. Execute migration runner (which enforces backup preflight)
    6. Verify final database state
    7. Mark schema as managed by runner (guard activation)
    8. Start application

    Fails closed on any error -- application will not start.
    """
    # 1. Resolve database path
    db_path = Path(os.environ.get("GREYWATCH_DB", str(DEFAULT_DB_PATH)))

    # 2. Ensure parent directory exists
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # 3. Safely create database file if missing
    try:
        ensure_database_file_exists(db_path)
    except MigrationStateError as exc:
        logger.error(f"Failed to create database file: {exc}")
        raise RuntimeError(f"Database initialization failed: {exc}") from exc

    # 4. Inspect migration state
    report = inspect_path(db_path)

    # 5. Check if migration is required
    migratable_states = {
        DatabaseState.FRESH,
        DatabaseState.LEDGER_ONLY,
        DatabaseState.LEGACY_READY,
        DatabaseState.PENDING,
    }

    # Track if migration was applied
    migration_applied = 0

    # 6. Execute migration if needed.  The runner performs the backup
    # preflight before opening a write connection, so startup and the manual
    # ``gw_migrate`` CLI enforce exactly the same policy.
    if report.state in migratable_states:
        try:
            result = migrate(str(db_path), dry_run=False)
            logger.info(f"Migration completed: {result}")
            if result.get("applied", 0) > 0:
                migration_applied = 1
        except (MigrationError, MigrationStateError, MigrationConflictError) as exc:
            logger.error(f"Migration failed: {exc}")
            raise RuntimeError(f"Database migration failed: {exc}") from exc
    else:
        # For CURRENT, UNVERSIONED, etc. - no migration needed
        logger.info(f"Database state: {report.state.value}; no migration required")

    # Store migration status in app state for health endpoint
    app.state.migration_applied = migration_applied
    app.state.schema_ready = True

    # 7. Verify final state
    final_report = inspect_path(db_path)
    if final_report.state not in (DatabaseState.CURRENT, DatabaseState.UNVERSIONED):
        logger.error(f"Database in unexpected state after startup: {final_report.state.value}")
        raise RuntimeError(
            f"Database in unexpected state after startup: {final_report.state.value}"
        )

    # 8. Activate guard so legacy initialize_database() cannot bypass
    from .siem import _set_schema_managed_by_runner
    _set_schema_managed_by_runner()

    # 9. Encrypt any webhook secrets left in plaintext by older versions. A key
    # problem is logged, not fatal: deliveries to that target fail visibly in
    # the delivery log instead of taking the whole console down.
    try:
        with notify._connect(db_path) as connection:
            if notify._tables_available(connection):
                upgraded = notify.encrypt_legacy_secrets(connection)
                if upgraded:
                    logger.info("Encrypted %d legacy webhook secret(s) at rest", upgraded)
    except Exception:  # pragma: no cover - must not block startup
        logger.exception("failed to encrypt legacy webhook secrets")

    # 10. Load Sigma rules once at startup so problems show in the log early
    # (detection would otherwise load them lazily on first ingest).
    try:
        sigma.engine()
    except Exception:  # pragma: no cover - a bad rule pack must not block startup
        logger.exception("failed to load Sigma rules")

    # 11. Start the background notification outbox drainer. It delivers asynchronously
    # so ingest never waits on a remote target. Disable with
    # GREYWATCH_NOTIFY_WORKER=0.
    try:
        notify.start_worker()
    except Exception:  # pragma: no cover - a worker failure must not block startup
        logger.exception("failed to start notification outbox worker")

    logger.info("Database startup initialization complete")

    yield

    # Shutdown: stop the outbox worker cleanly.
    notify.stop_worker()


app = FastAPI(
    title="Greywatch API",
    description="Open-source security monitoring and SIEM platform",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(RateLimitMiddleware)

app.add_middleware(MaxBodySizeMiddleware)


class IngestRequest(BaseModel):
    lines: list[str] = Field(min_length=1, max_length=1000)
    # Optional, client-generated idempotency key per event. ``event_ids[i]`` is
    # the stable identifier for ``lines[i]``; entries may be ``None`` for events
    # the client does not wish to idempotency-key (they keep the existing
    # stateless, non-deduplicated behavior). When provided, the list must be the
    # same length as ``lines``.
    event_ids: list[str | None] | None = None


# --------------------------------------------------------------------------- #
# Trust boundary (applied to ALL requests by the _trust_boundary middleware)
# --------------------------------------------------------------------------- #
#
# The ``GREYWATCH_JOURNAL_ENABLED`` and ``GREYWATCH_SURICATA_ENABLED`` flags are
# *collection toggles* (they start/stop the continuous collector loop), never
# access control. The endpoint docstrings below make this explicit. Access to
# the write/collect endpoints is instead enforced here, in two modes:
#
#   * Token (network exposure): if ``GREYWATCH_API_TOKEN`` is set, callers must
#     authenticate with ``Authorization: Bearer <token>``, ``X-API-Key:
#     <token>``, or the proxy-injected ``X-Greywatch-Token`` header. Comparison
#     is constant-time. Missing/invalid -> 401.
#   * Agent API key (ingestion integrations): ``gw_...`` keys in
#     ``Authorization`` or ``X-API-Key`` are authenticated exclusively and are
#     restricted to ``POST /api/v1/events/ingest``. Invalid/expired/revoked
#     keys -> 401 and never fall back to the shared token.
#   * Loopback (local default): with no token set (the default for local
#     development), only loopback peers may invoke these endpoints; remote
#     peers get 403. Set ``GREYWATCH_API_LOOPBACK_ONLY=0`` to disable this
#     check (e.g. behind an authenticating reverse proxy).
#
# The server is launched with ``uvicorn`` (see README), whose default bind is
# loopback, so the intended local/trusted-host deployment already passes this
# gate. This guard additionally protects operators who re-launch with
# ``--host 0.0.0.0``: only ``/`` and ``/health`` are public, while every other
# endpoint -- including the read endpoints that expose raw_message and alert
# evidence -- is gated (loopback peer or a valid token). The dashboard (static
# JS) cannot carry a token, so it assumes a local / trusted-host browser; a
# network-exposed dashboard requires an auth-terminating reverse proxy.


def _is_loopback_host(host: str | None) -> bool:
    """Whether the request peer is the local/trusted host.

    Starlette's :class:`~starlette.testclient.TestClient` advertises the
    sentinel peer host ``"testclient"``, which is treated as local so local
    development and tests are unaffected. A concrete peer is matched with
    :func:`ipaddress.ip_address` -- only loopback addresses (``127.0.0.0/8``,
    ``::1``) are accepted.

    An **unknown** peer (``host is None``; the ASGI scope provided no client
    address) is treated as **not** loopback: fail-closed, never silently
    trusted. Operators behind a peer-hiding proxy should set a token or disable
    the loopback check (see :func:`_check_trust_boundary`) instead of relying on
    the peer alone.
    """
    if host == "testclient":
        # Starlette's TestClient advertises the sentinel peer host "testclient";
        # treat it as local so local dev / tests are unaffected.
        return True
    # An unknown peer (ASGI scope provided no client address) is NOT trusted:
    # fail-closed. Operators behind a peer-hiding proxy must set a token or
    # GREYWATCH_API_LOOPBACK_ONLY=0 rather than relying on the peer check.
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


PUBLIC_PATHS = frozenset({"/", "/health"})


def _record_auth_method(request: Request, method: str) -> None:
    """Expose the resolved trust method on the request for downstream handlers.

    Best-effort by design: ``_check_trust_boundary`` is also exercised directly
    by unit tests through lightweight fake requests that implement only
    ``client``/``headers``/``url``. Recording the method must never change the
    accept/reject outcome, so a request without a ``state`` is simply skipped.
    """
    state = getattr(request, "state", None)
    if state is not None:
        state.auth_method = method


def _check_trust_boundary(request: Request) -> tuple[int, str] | None:
    """Evaluate Greywatch's trust boundary for a single request.

    Returns ``(status_code, detail)`` when the request must be denied, or
    ``None`` when it is allowed through.

    Three authentication modes:
    1. Agent API Key (gw_*): Valid for ingestion endpoints only
       (/api/v1/events/ingest). Agent keys are denied for admin/read endpoints.
    2. Legacy Token (GREYWATCH_API_TOKEN): Valid for all non-public endpoints.
       Accepted from the reverse-proxy ``X-Greywatch-Token`` header, a direct
       ``Authorization: Bearer`` header, or ``X-API-Key``.
    3. Loopback (default): Only loopback peers allowed for non-public endpoints.

    The check applies uniformly to reads and writes in modes 2 and 3.
    In mode 1 (agent key), access is restricted to ingestion endpoints only.

    Credential precedence is deliberately strict: if either ``Authorization``
    or ``X-API-Key`` carries a ``gw_*`` value, that value is treated as an
    agent credential and is the *only* credential considered. A failed agent
    authentication is never downgraded to the shared token. This is what keeps
    the supplied Caddy deployment from turning a revoked/expired agent key into
    legacy shared-token access.
    """
    path = request.url.path

    auth_headers = request.headers.getlist("Authorization")
    api_key_headers = [
        value.strip() for value in request.headers.getlist("X-API-Key")
    ]
    proxy_token_headers = [
        value.strip() for value in request.headers.getlist("X-Greywatch-Token")
    ]

    bearer_credentials = [
        value[len("Bearer "):].strip()
        for value in auth_headers
        if value.lower().startswith("bearer ")
    ]

    # Agent credentials are exclusive. Prefer Authorization when it carries an
    # agent key (historical behavior), otherwise accept X-API-Key. Caddy
    # preserves Authorization and forwards X-API-Key, so either shape works
    # behind the proxy without the shared token overwriting the agent key.
    #
    # Every header value is inspected, not just the first: Caddy matches any
    # duplicate header value, and reading only the first would let a request
    # pair a shared token with a gw_* value that Caddy routed to the agent
    # ingress. Treating any gw_* value as exclusive keeps that fail-closed.
    # The same helper is used by PreAuthAgentRateLimitMiddleware so the
    # pre-authentication limiter and this boundary agree on what counts as an
    # agent-key attempt.
    agent_key = _agent_key_from_headers(request.headers)

    if agent_key:
        # Agent API key authentication - only allow ingestion endpoints
        result = authenticate_api_key(agent_key)
        if not result:
            return 401, "Invalid or revoked agent API key"

        # Agent keys can ONLY access ingestion endpoints
        allowed_agent_paths = {
            "/api/v1/events/ingest",
        }
        if path not in allowed_agent_paths:
            return 403, "Agent API keys are restricted to ingestion endpoints only"

        # Attach agent context to request for downstream use
        request.state.agent = result.agent
        request.state.api_key = result.api_key
        _record_auth_method(request, "agent")
        return None

    # Legacy token authentication (GREYWATCH_API_TOKEN). The proxy-injected
    # header is checked first, then direct-client headers.
    token = get_api_token()
    if token:
        candidates = (
            *proxy_token_headers,
            *bearer_credentials,
            *api_key_headers,
        )
        if not any(
            candidate and _credentials_match(candidate, token)
            for candidate in candidates
        ):
            return 401, "Authentication required"
        # Expose the resolved method so handlers (e.g. GET /api/v1/me) can
        # report the genuine trust path without re-deriving it. A Caddy-fronted
        # session authenticates with the proxy-injected shared token and is
        # indistinguishable here from a direct token client, so it reports
        # "token" (see get_me).
        _record_auth_method(request, "token")
        return None

    # Loopback mode (default)
    _record_auth_method(request, "loopback")
    if os.environ.get("GREYWATCH_API_LOOPBACK_ONLY", "1").lower() in (
        "0",
        "false",
        "no",
    ):
        return None

    peer = request.client.host if request.client else None
    if not _is_loopback_host(peer):
        return (
            403,
            "Greywatch's API is restricted to the local host by default. Set "
            "GREYWATCH_API_TOKEN to authenticate remote callers, or set "
            "GREYWATCH_API_LOOPBACK_ONLY=0 behind an authenticating reverse "
            "proxy.",
        )
    return None


@app.middleware("http")
async def _trust_boundary(request: Request, call_next):
    """Apply the trust boundary to every request.

    ``/`` and ``/health`` are public (load-balancer boot checks); every other
    endpoint -- including the read endpoints that expose event/alert data -- is
    subject to :func:`_check_trust_boundary`. A denied request never reaches the
    downstream handler, so a failed-auth request has no collection/ingest side
    effects.

    Successfully authenticated agent API keys are additionally subject to the
    per-agent token bucket. This check runs after authentication (so failed
    auth never consumes agent quota) and before the downstream endpoint.
    Agent keys are currently restricted to ingestion, so the ``ingestion``
    category applies.

    The synchronous trust-boundary check is executed in Starlette's threadpool.
    Agent-key authentication performs PBKDF2-HMAC-SHA256 (600k iterations by
    default) and SQLite access; running that inline on the event loop would
    block health checks and every other in-flight request for the duration of
    the hash. ``run_in_threadpool`` keeps the event loop free while preserving
    the exact same authentication and constant-time comparison semantics.
    """
    if request.url.path in PUBLIC_PATHS:
        return await call_next(request)
    # Security review finding M2: keep PBKDF2 and SQLite work off the loop.
    denied = await run_in_threadpool(_check_trust_boundary, request)
    if denied is not None:
        status_code, detail = denied
        _log_denied_request(
            reason="authentication_required"
            if status_code == 401
            else "remote_peer_not_allowed",
            method=request.method,
            path=request.url.path,
            status_code=status_code,
            peer=_client_peer(request.scope),
        )
        headers = {"WWW-Authenticate": "Bearer"} if status_code == 401 else {}
        return JSONResponse(
            status_code=status_code,
            headers=headers,
            content={"detail": detail},
        )

    # Per-agent rate limiting applies only to successfully authenticated agent
    # API keys. Legacy-token and loopback requests never set request.state.agent
    # and are governed solely by the existing global RateLimitMiddleware.
    agent = getattr(request.state, "agent", None)
    if agent is not None:
        allowed, retry_after = await check_agent_rate_limit(agent.id, "ingestion")
        if not allowed:
            _log_denied_request(
                reason="agent_rate_limit_exceeded",
                method=request.method,
                path=request.url.path,
                status_code=429,
                peer=_client_peer(request.scope),
            )
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after)},
                content={"detail": "Agent rate limit exceeded"},
            )

    return await call_next(request)


# Registered after the trust boundary so it is the outermost middleware:
# agent-key floods are rejected before authentication, audit writes, body
# buffering, or the global limiter. Non-agent and non-HTTP requests pass
# straight through.
app.add_middleware(PreAuthAgentRateLimitMiddleware)


@app.get("/", tags=["meta"])
def root():
    return {
        "name": "Greywatch",
        "status": "in-development",
        "docs": "/docs",
    }


# In-memory rate limit for the public /health endpoint: client IP -> request
# timestamps (seconds since epoch). 60 requests per minute per client IP.
_health_requests = {}
_health_lock = threading.Lock()
_HEALTH_RATE_LIMIT = 60
_HEALTH_WINDOW_SECONDS = 60.0


@app.get("/health", tags=["meta"])
def health(
    request: Request,
    schema_check: bool = Query(default=False),
):
    # Simple in-memory rate limit: 60 requests per minute per client IP.
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    with _health_lock:
        stamps = [
            t
            for t in _health_requests.get(client_ip, [])
            if now - t < _HEALTH_WINDOW_SECONDS
        ]
        if len(stamps) >= _HEALTH_RATE_LIMIT:
            return JSONResponse(status_code=429, content={"detail": "Too many requests"})
        stamps.append(now)
        _health_requests[client_ip] = stamps

    # Lightweight health check - avoid PRAGMA quick_check on every request
    # Just verify the database file exists and we can connect
    import os
    from pathlib import Path
    from .siem import DEFAULT_DB_PATH, _connection

    db_path = Path(os.environ.get("GREYWATCH_DB", str(DEFAULT_DB_PATH)))
    db_exists = db_path.exists()

    # Try a simple connection test without full inspection
    schema_ready = False
    database_state = "unknown"
    if db_exists:
        try:
            with _connection() as conn:
                conn.execute("SELECT 1").fetchone()
            schema_ready = True
            database_state = "connected"
        except Exception:
            schema_ready = False
            database_state = "error"

    # Get migration status from app state
    migration_applied = getattr(request.app.state, "migration_applied", 0)

    body = {
        "status": "ok" if schema_ready else "degraded",
        "service": "greywatch-api",
        "version": "0.2.0",
        "schema_ready": schema_ready,
        "migration_applied": migration_applied,
        "database_state": database_state,
    }

    # API-004: opt-in, read-only schema inspection. This is deliberately off by
    # default so the routine boot probe stays cheap; when requested it uses the
    # read-only ``inspect_path`` (which never writes to the database or its
    # directory) and never raises -- a failed check degrades the report only.
    if schema_check:
        body["schema"] = _schema_health_report(db_path)

    return body


def _schema_health_report(db_path) -> dict:
    """Return a read-only schema/summary report for the ``/health`` check.

    Uses :func:`backend.app.migration_state.inspect_path`, which opens the
    database ``mode=ro`` (copying WAL companions to a temp directory when
    needed) so the original database and its directory are never modified.
    Any failure is reported as ``state="unreadable"`` rather than raised, so
    the health endpoint never returns a 500 for a schema-check request.
    """
    try:
        from .migration_state import inspect_path

        report = inspect_path(db_path)
        return {
            "state": report.state.value if report.state is not None else None,
            "applied_version": report.applied_version,
            "latest_version": report.latest_version,
            "ledger_present": report.ledger_present,
            "detail": report.detail,
        }
    except Exception as exc:  # noqa: BLE001 - health must never raise
        return {"state": "unreadable", "detail": f"{type(exc).__name__}: {exc}"}


@app.get("/api/v1/me", tags=["meta"])
def get_me(request: Request):
    """Return the effective operator session for the current request.

    Greywatch is deliberately single-operator: there is no user database. This
    endpoint reports *how the current request authenticated*, so the profile UI
    can render the genuine session instead of placeholder data. Reaching this
    handler already proves the request passed the trust boundary, so
    ``authenticated`` is always ``true``; the endpoint never claims more.

    ``method`` is the trust path the boundary resolved
    (``request.state.auth_method``):

    * ``"loopback"`` -- no ``GREYWATCH_API_TOKEN`` is configured and the caller
      is the local/trusted host (or ``GREYWATCH_API_LOOPBACK_ONLY=0`` is set and
      no credential is enforced).
    * ``"token"`` -- the request authenticated with the shared
      ``GREYWATCH_API_TOKEN`` (Bearer, ``X-Greywatch-Token``, or ``X-API-Key``).
      **The backend cannot distinguish a direct token client from a
      Caddy-fronted session**: Caddy terminates basic auth and injects that same
      token, so a basic-auth session reports ``"token"``.

    Agent API keys (``gw_*``) are restricted to the ingestion endpoint and can
    never reach this route, so ``method`` is never ``"agent"`` here.

    ``operator`` is configuration, not an authenticated identity:
    ``GREYWATCH_OPERATOR_NAME`` (default ``"Operator"``) and the optional
    ``GREYWATCH_OPERATOR_EMAIL`` (``null`` when unset).
    """
    method = getattr(request.state, "auth_method", "loopback")
    if method not in ("loopback", "token"):
        # Defensive only: agent keys are forbidden off the ingest route, so an
        # "agent" value cannot legitimately reach here. Never surface an
        # unexpected internal value as if it were a session method.
        method = "token" if get_api_token() else "loopback"
    return {
        "method": method,
        "authenticated": True,
        "operator": {
            "name": get_operator_name(),
            "email": get_operator_email(),
        },
    }


@app.post("/api/v1/events/ingest", tags=["ingestion"])
def ingest(request: IngestRequest, http_request: Request):
    """Ingest raw log lines and evaluate configured detection rules.

    Access is governed by the Greywatch trust boundary (see
    :func:`_trust_boundary`); this endpoint is not gated by any
    ``GREYWATCH_*_ENABLED`` feature flag.

    Each ``lines[i]`` may be idempotency-keyed by ``event_ids[i]`` (a
    client-generated stable identifier). Replaying the same identifier does not
    insert a duplicate event or increment detection counts; see
    :func:`backend.app.siem.ingest_lines` for the count contract.

    The response now includes ``id_map``: a list parallel to the input
    ``lines`` where each entry is ``{"id": <db_id>, "source_record_id": <eid>}``
    for inserted events, or ``null`` for skipped lines (duplicates, integrity
    races, or unparsable). This lets clients map their client-generated
    identifiers to the stored event rows.

    Agent attribution: if authenticated with an agent API key, events are
    automatically attributed to that agent. The agent identity comes from the
    authenticated request context, never from the event body.
    """
    # Get agent_id from request context (set by trust boundary for agent auth)
    agent_id = getattr(http_request.state, "agent", None)
    agent_id = agent_id.id if agent_id else None

    try:
        return ingest_lines(request.lines, request.event_ids, agent_id=agent_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/v1/events", tags=["events"])
def get_events(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """List stored events, newest first, with server-side pagination.

    ``count`` is the number of events on this page; ``offset`` skips the first
    ``offset`` matching rows. The response shape (``count``/``events``) is
    unchanged, and ``offset=0`` (the default) preserves the original behavior.
    """
    events = list_events(limit, offset)
    return {"count": len(events), "events": events}


def _with_intel(rows: list[dict], key: str = "source_ip") -> list[dict]:
    """Attach compact source-IP enrichment to each row (never raises)."""
    for row in rows:
        try:
            row["source_intel"] = intel.compact(row.get(key))
        except Exception:  # pragma: no cover - enrichment is best-effort
            logger.exception("intel enrichment failed")
            row["source_intel"] = None
    return rows


@app.get("/api/v1/alerts", tags=["alerts"])
def get_alerts(
    status: Literal["open", "closed", "all"] = "open",
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    source_ip: str | None = Query(default=None),
):
    """List alerts with server-side pagination and optional source-IP filter.

    ``count`` is the number of alerts on this page; ``total`` is the number of
    alerts matching ``status``/``source_ip`` across all pages.
    """
    alerts = list_alerts(status=status, limit=limit, offset=offset, source_ip=source_ip)
    return {
        "count": len(alerts),
        "total": count_alerts(status=status, source_ip=source_ip),
        "alerts": _with_intel(alerts),
    }


@app.get("/api/v1/alerts/{alert_id}", tags=["alerts"])
def get_alert(alert_id: int):
    result = get_alert_detail(alert_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert = result.get("alert") if isinstance(result, dict) else None
    if isinstance(alert, dict):
        _with_intel([alert])
        result["source_history"] = _ip_history(alert.get("source_ip"))
    if isinstance(result, dict):
        _with_intel(result.get("evidence_events") or [])
    return result


@app.post("/api/v1/alerts/{alert_id}/close", tags=["alerts"])
def resolve_alert(alert_id: int):
    if not close_alert(alert_id):
        raise HTTPException(
            status_code=404,
            detail="Open alert not found",
        )

    return {"id": alert_id, "status": "closed"}


@app.get("/api/v1/incidents", tags=["incidents"])
def get_incidents(
    status: Literal["open", "acknowledged", "resolved", "all"] = "open",
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    source_ip: str | None = Query(default=None),
):
    """List correlated incidents.

    Supports server-side pagination via ``limit`` and ``offset`` and optional
    filtering by ``source_ip``. ``count`` is the number of incidents on this
    page; ``total`` is the number of incidents matching ``status``/``source_ip``
    across all pages.

    Access is governed by the Greywatch trust boundary (see
    :func:`_trust_boundary`).
    """
    incidents = list_incidents(
        status=status, limit=limit, offset=offset, source_ip=source_ip
    )
    return {
        "count": len(incidents),
        "total": count_incidents(status=status, source_ip=source_ip),
        "incidents": _with_intel(incidents),
    }


@app.get("/api/v1/incidents/{incident_id}", tags=["incidents"])
def get_incident_endpoint(incident_id: int):
    """Return a single incident with its related events in chronological order."""
    result = get_incident(incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    _with_intel([result])
    _with_intel(result.get("related_events") or [])
    result["source_history"] = _ip_history(result.get("source_ip"))
    return result


@app.post("/api/v1/incidents/{incident_id}/acknowledge", tags=["incidents"])
def acknowledge_incident_endpoint(incident_id: int):
    """Acknowledge an open incident (open -> acknowledged)."""
    result = acknowledge_incident(incident_id)
    if not result["ok"]:
        if result["error"] == "not_found":
            raise HTTPException(status_code=404, detail="Incident not found")
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot acknowledge incident in status "
                f"'{result.get('status', 'unknown')}'"
            ),
        )
    incident = get_incident(incident_id)
    return {"id": incident_id, "status": incident["status"]}


@app.post("/api/v1/incidents/{incident_id}/resolve", tags=["incidents"])
def resolve_incident_endpoint(incident_id: int):
    """Resolve an open or acknowledged incident (-> resolved)."""
    result = resolve_incident(incident_id)
    if not result["ok"]:
        if result["error"] == "not_found":
            raise HTTPException(status_code=404, detail="Incident not found")
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot resolve incident in status "
                f"'{result.get('status', 'unknown')}'"
            ),
        )
    incident = get_incident(incident_id)
    return {"id": incident_id, "status": incident["status"]}


@app.get("/api/v1/journal/status", tags=["journal"])
def journal_status():
    """Report journal-collection checkpoint state and enabled flag."""
    return collector.status()


@app.post("/api/v1/journal/collect", tags=["journal"])
def journal_collect():
    """Trigger a single journal collection cycle.

    Useful for manual collection and verification. **Continuous collection** is
    controlled by ``GREYWATCH_JOURNAL_ENABLED`` (a collection *toggle*); this
    endpoint runs one cycle regardless of that toggle. **Access** is governed by
    the Greywatch trust boundary (``GREYWATCH_API_TOKEN``, or loopback
    enforcement) -- see :func:`_trust_boundary` -- and is never implied by
    this flag. Returns a summary of the cycle.
    """
    config = collector.get_config()
    result = collector.collect_once(config)
    return {
        "records_seen": result.records_seen,
        "events_ingested": result.events_ingested,
        "alerts": result.new_alerts,
        "fallback_used": result.fallback_used,
        "errors": _sanitize_errors(result.errors),
    }


@app.get("/api/v1/suricata/status", tags=["suricata"])
def suricata_status():
    """Return Suricata EVE collector checkpoint state.

    Suricata collection is optional and disabled by default. The collector
    state (`last_offset`, `last_event_ts`, `events_ingested`, `last_run_at`)
    lives in the shared `collector_state` table alongside the journal
    collector. A missing EVE file is reported here as ``last_offset: null``.
    """
    return suricata.status()


@app.post("/api/v1/suricata/collect", tags=["suricata"])
def suricata_collect():
    """Trigger a single Suricata EVE collection cycle.

    Useful for manual collection and verification. **Continuous collection** is
    controlled by ``GREYWATCH_SURICATA_ENABLED`` (a collection *toggle*); this
    endpoint runs one cycle regardless of that toggle. **Access** is governed by
    the Greywatch trust boundary (``GREYWATCH_API_TOKEN``, or loopback
    enforcement) -- see :func:`_trust_boundary` -- and is never implied by
    this flag. If the EVE file is missing or unreadable the error is reported in
    `errors` (HTTP 200) rather than raised.
    """
    config = suricata.get_config()
    result = suricata.collect_once(config)
    return {
        "records_seen": result.records_seen,
        "events_ingested": result.events_ingested,
        "alerts": result.new_alerts,
        "fallback_used": result.fallback_used,
        "errors": _sanitize_errors(result.errors),
    }


# =============================================================================
# Agent Management Endpoints (Admin Only)
# =============================================================================

class AgentCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_-]+$")
    display_name: str | None = Field(default=None, max_length=256)
    description: str | None = Field(default=None, max_length=1024)


class AgentUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=256)
    description: str | None = Field(default=None, max_length=1024)


class AgentDeactivateRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=512)


class ApiKeyCreateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=128)
    expires_at: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:?\d{2})?$")


class ApiKeyRevokeRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=512)


class ApiKeyRotateRequest(BaseModel):
    pass  # No body needed


@app.get("/api/v1/admin/agents", tags=["admin", "agents"])
def admin_list_agents(
    status: str | None = Query(default=None, pattern=r"^(active|inactive|revoked)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """List all agents (admin only).

    Requires legacy token authentication or loopback access.
    Agent API keys cannot access this endpoint.
    """
    agents = list_agents(status=status, limit=limit, offset=offset)
    return {
        "count": len(agents),
        "agents": [
            {
                "id": a.id,
                "name": a.name,
                "display_name": a.display_name,
                "description": a.description,
                "status": a.status,
                "created_at": a.created_at,
                "updated_at": a.updated_at,
                "last_seen_at": a.last_seen_at,
                "deactivated_at": a.deactivated_at,
                "deactivated_reason": a.deactivated_reason,
            }
            for a in agents
        ],
    }


@app.get("/api/v1/admin/agents/{agent_id}", tags=["admin", "agents"])
def admin_get_agent(agent_id: int):
    """Get agent details (admin only)."""
    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return {
        "id": agent.id,
        "name": agent.name,
        "display_name": agent.display_name,
        "description": agent.description,
        "status": agent.status,
        "created_at": agent.created_at,
        "updated_at": agent.updated_at,
        "last_seen_at": agent.last_seen_at,
        "deactivated_at": agent.deactivated_at,
        "deactivated_reason": agent.deactivated_reason,
    }


@app.post("/api/v1/admin/agents", tags=["admin", "agents"])
def admin_create_agent(request: AgentCreateRequest):
    """Create a new agent (admin only)."""
    try:
        agent = create_agent(
            name=request.name,
            display_name=request.display_name,
            description=request.description,
            actor="admin_api",
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return {
        "id": agent.id,
        "name": agent.name,
        "display_name": agent.display_name,
        "description": agent.description,
        "status": agent.status,
        "created_at": agent.created_at,
        "updated_at": agent.updated_at,
    }


@app.patch("/api/v1/admin/agents/{agent_id}", tags=["admin", "agents"])
def admin_update_agent(agent_id: int, request: AgentUpdateRequest):
    """Update agent metadata (admin only)."""
    agent = update_agent(
        agent_id,
        display_name=request.display_name,
        description=request.description,
        actor="admin_api",
    )
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return {
        "id": agent.id,
        "name": agent.name,
        "display_name": agent.display_name,
        "description": agent.description,
        "status": agent.status,
        "created_at": agent.created_at,
        "updated_at": agent.updated_at,
    }


@app.post("/api/v1/admin/agents/{agent_id}/deactivate", tags=["admin", "agents"])
def admin_deactivate_agent(agent_id: int, request: AgentDeactivateRequest):
    """Deactivate an agent and revoke all its keys (admin only)."""
    success = deactivate_agent(agent_id, request.reason, actor="admin_api")
    if not success:
        agent = get_agent(agent_id)
        if not agent:
            raise HTTPException(status_code=404, detail="Agent not found")
        raise HTTPException(status_code=409, detail="Agent is not active")
    return {"id": agent_id, "status": "inactive"}


@app.get("/api/v1/admin/agents/{agent_id}/keys", tags=["admin", "agents"])
def admin_list_agent_keys(agent_id: int, status: str | None = Query(default=None, pattern=r"^(active|revoked|expired)$")):
    """List API keys for an agent (admin only)."""
    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    keys = list_api_keys(agent_id, status=status)
    return {
        "count": len(keys),
        "keys": [
            {
                "id": k.id,
                "key_prefix": k.key_prefix,
                "name": k.name,
                "status": k.status,
                "created_at": k.created_at,
                "expires_at": k.expires_at,
                "revoked_at": k.revoked_at,
                "revoked_reason": k.revoked_reason,
                "last_used_at": k.last_used_at,
            }
            for k in keys
        ],
    }


@app.post("/api/v1/admin/agents/{agent_id}/keys", tags=["admin", "agents"])
def admin_create_agent_key(agent_id: int, request: ApiKeyCreateRequest):
    """Create a new API key for an agent (admin only).

    The plaintext key is returned ONLY ONCE in the response.
    Store it securely - it cannot be retrieved again.
    """
    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    if agent.status != "active":
        raise HTTPException(status_code=409, detail="Agent is not active")

    try:
        key = create_api_key(
            agent_id=agent_id,
            name=request.name,
            expires_at=request.expires_at,
            actor="admin_api",
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    return {
        "id": key.id,
        "key_prefix": key.key_prefix,
        "name": key.name,
        "plaintext_key": key.plaintext_key,  # ONLY returned once!
        "status": key.status,
        "created_at": key.created_at,
        "expires_at": key.expires_at,
    }


@app.post("/api/v1/admin/keys/{key_id}/revoke", tags=["admin", "agents"])
def admin_revoke_key(key_id: int, request: ApiKeyRevokeRequest):
    """Revoke an API key (admin only)."""
    success = revoke_api_key(key_id, request.reason, actor="admin_api")
    if not success:
        key = get_api_key(key_id)
        if not key:
            raise HTTPException(status_code=404, detail="API key not found")
        raise HTTPException(status_code=409, detail="Key is not active")
    return {"id": key_id, "status": "revoked"}


@app.post("/api/v1/admin/keys/{key_id}/rotate", tags=["admin", "agents"])
def admin_rotate_key(key_id: int):
    """Rotate an API key (admin only).

    Creates a new key and immediately revokes the old one in a single transaction.
    The new key's plaintext is returned ONLY ONCE in the response.
    """
    try:
        key = rotate_api_key(key_id, actor="admin_api")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    return {
        "id": key.id,
        "key_prefix": key.key_prefix,
        "name": key.name,
        "plaintext_key": key.plaintext_key,  # ONLY returned once!
        "status": key.status,
        "created_at": key.created_at,
        "expires_at": key.expires_at,
    }


def _open_alert_counts() -> dict[str, int]:
    try:
        with siem._connection() as connection:
            rows = connection.execute(
                "SELECT rule_id, COUNT(*) AS total FROM alerts WHERE status = 'open' GROUP BY rule_id"
            ).fetchall()
    except sqlite3.Error:
        return {}
    return {row["rule_id"]: row["total"] for row in rows}


def _rules_payload(result: "sigma.LoadResult") -> dict:
    counts = _open_alert_counts()
    builtin = [
        {
            "id": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "attack_ids": [part.strip() for part in rule.attack_id.split("/") if part.strip()],
            "source": "builtin",
            "logic": (
                f"{rule.threshold} event(s) within {rule.window_minutes} min"
                + (f" (or {rule.burst_threshold} burst)" if rule.burst_threshold else "")
            ),
            "references": list(rule.references),
            "open_alerts": counts.get(rule.id, 0),
        }
        for rule in rules.all_rules()
        if not rule.id.startswith(sigma.RULE_PREFIX)
    ]
    sigma_rules = []
    for rule in result.rules:
        summary = rule.summary()
        summary["file"] = sigma.display_path(rule.path)
        summary["source"] = "sigma"
        summary["open_alerts"] = counts.get(rule.rule_id, 0)
        sigma_rules.append(summary)
    status = result.summary()
    status["skipped"] = [
        {"file": sigma.display_path(Path(item["file"])), "reason": item["reason"]}
        for item in status["skipped"]
    ]
    status["directories"] = [sigma.display_path(Path(d)) for d in status["directories"]]
    try:
        intel_available = intel.store().has_data
    except Exception:  # pragma: no cover
        intel_available = False
    return {
        "builtin": builtin,
        "sigma": sigma_rules,
        "sigma_status": status,
        "intel_available": intel_available,
    }


def _ip_history(ip: str | None) -> dict | None:
    if intel.parse_ip(ip) is None:
        return None
    try:
        with siem._connection() as connection:
            return intel.history(connection, str(ip))
    except sqlite3.Error:
        return None


@app.get("/api/v1/intel/status", tags=["intel"])
def intel_status():
    """Which GeoIP / ASN databases and blocklists are loaded, with attribution."""
    return intel.store().status()


@app.get("/api/v1/intel/ip/{ip}", tags=["intel"])
def intel_ip(ip: str):
    """Everything known about one IP: scope, geo, ASN, blocklists, local history."""
    result = intel.lookup(ip)
    if result is None:
        raise HTTPException(status_code=400, detail="Not a valid IP address")
    result["history"] = _ip_history(result["ip"])
    result["attribution"] = intel.store().status()["attribution"]
    return result


@app.get("/api/v1/rules", tags=["rules"])
def list_rules():
    """Every detection rule: built-ins, loaded Sigma rules, and skipped files.

    Skipped Sigma files are listed with the reason (unsupported telemetry,
    unknown field, invalid YAML ...) so nothing is silently ignored.
    """
    return _rules_payload(sigma.engine())


@app.post("/api/v1/rules/reload", tags=["rules"])
def reload_rules():
    """Re-read Sigma rules from ``GREYWATCH_SIGMA_RULES_DIR`` without a restart."""
    result = sigma.reload()
    # Changing the active detection set is security-relevant: record it in
    # the tamper-evident audit chain (best-effort, never blocks the reload).
    _audit_log(
        "sigma_rules_reloaded",
        actor="operator",
        detail={"loaded": len(result.rules), "skipped": len(result.skipped)},
    )
    return _rules_payload(result)


@app.get("/api/v1/admin/audit-log", tags=["admin", "audit"])
def admin_get_audit_log(
    agent_id: int | None = Query(default=None),
    event_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Get audit log entries (admin only)."""
    entries = get_audit_log(agent_id=agent_id, event_type=event_type, limit=limit, offset=offset)
    return {
        "count": len(entries),
        "entries": entries,
    }


# =============================================================================
# Notification Delivery Endpoints (Admin Only)
# =============================================================================


class NotificationWebhookInput(BaseModel):
    url: str | None = Field(default=None, max_length=2048)
    secret: str | None = Field(default=None, max_length=1024)


class NotificationEmailInput(BaseModel):
    to: list[str] | None = None
    from_: str | None = Field(default=None, alias="from", max_length=320)


class NotificationTargetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    type: Literal["webhook", "email"]
    enabled: bool = True
    min_severity: Literal["low", "medium", "high"] = "low"
    rule_ids: list[str] | None = None
    webhook: NotificationWebhookInput | None = None
    email: NotificationEmailInput | None = None
    digest_seconds: int | None = Field(default=None, ge=0, le=86400)


class NotificationTargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    type: Literal["webhook", "email"] | None = None
    enabled: bool | None = None
    min_severity: Literal["low", "medium", "high"] | None = None
    rule_ids: list[str] | None = None
    webhook: NotificationWebhookInput | None = None
    email: NotificationEmailInput | None = None
    digest_seconds: int | None = Field(default=None, ge=0, le=86400)


class NotificationTestRequest(BaseModel):
    id: int


@app.get("/api/v1/admin/notifications", tags=["admin", "notifications"])
def admin_list_notifications():
    """List configured notification targets (admin only).

    Webhook secrets are never returned; only ``webhook.has_secret``.
    """
    targets = notify.list_targets()
    return {"count": len(targets), "targets": targets}


@app.post("/api/v1/admin/notifications", tags=["admin", "notifications"])
def admin_create_notification(request: NotificationTargetCreate):
    """Create a notification target (admin only)."""
    try:
        target = notify.create_target(request.model_dump(by_alias=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return target


@app.patch("/api/v1/admin/notifications/{notification_id}", tags=["admin", "notifications"])
def admin_update_notification(notification_id: int, request: NotificationTargetUpdate):
    """Update a notification target (admin only)."""
    try:
        target = notify.update_target(
            notification_id,
            request.model_dump(exclude_unset=True, by_alias=True),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if target is None:
        raise HTTPException(status_code=404, detail="Notification target not found")
    return target


@app.delete("/api/v1/admin/notifications/{notification_id}", tags=["admin", "notifications"])
def admin_delete_notification(notification_id: int):
    """Delete a notification target and its queued deliveries (admin only)."""
    if not notify.delete_target(notification_id):
        raise HTTPException(status_code=404, detail="Notification target not found")
    return {"id": notification_id, "deleted": True}


@app.get(
    "/api/v1/admin/notifications/{notification_id}/deliveries",
    tags=["admin", "notifications"],
)
def admin_notification_deliveries(
    notification_id: int,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Return the delivery log for a notification target (admin only)."""
    if notify.get_target(notification_id) is None:
        raise HTTPException(status_code=404, detail="Notification target not found")
    return notify.list_deliveries(notification_id, limit=limit, offset=offset)


@app.post("/api/v1/admin/notifications/test", tags=["admin", "notifications"])
def admin_test_notification(request: NotificationTestRequest):
    """Send a synthetic alert to one target synchronously (admin only)."""
    try:
        result = notify.send_test(request.id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Notification target not found")
    return {"sent": bool(result["sent"]), "delivery": result["delivery"]}
