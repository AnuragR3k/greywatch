# Greywatch Notifications (v0.2.1)

Outbound alert delivery for Greywatch: **webhook** and **email**, driven by a
durable outbox so a slow or unreachable target can never delay or lose an
ingestion.

> Scope: this document covers alert delivery, the notification target schema,
> the delivery log, and the `/api/v1/admin/notifications*` routes. Agent and
> key administration lives in [`ADMIN_API.md`](ADMIN_API.md).

---

## 1. How it works

```
ingest ──► alert INSERT ──► outbox INSERT ──► COMMIT
                                  │
                                  ▼
                    background worker / drainer
                                  │
                     ┌────────────┴────────────┐
                     ▼                         ▼
               WebhookTransport          EmailTransport
                  (httpx)                  (smtplib)
                     │                         │
                     └────────► delivery log ◄─┘
                              (pending→sent/failed)
```

1. **Enqueue inside the alert transaction.** When `siem` creates a new alert
   (SSH brute force, Suricata, or a future rule), `notify.enqueue_for_alerts`
   runs on the *same SQLite connection and transaction*. For every enabled
   target that matches the alert it inserts one `notification_outbox` row and
   one `notification_deliveries` row (status `pending`). If the alert commits,
   the queue row commits; if the transaction rolls back, neither exists.
   Nothing on this path performs network I/O.
2. **Deliver asynchronously.** A background worker in the FastAPI lifespan
   drains due deliveries every `GREYWATCH_NOTIFY_POLL_SECONDS` (default 15s).
   Each drain uses its own short connection with WAL + `busy_timeout`, so it
   does not fight the ingestion writer for the lock.
3. **Record the result.** Every attempt updates the delivery row: `attempts`,
   `response_code`, `error`, `status`, `updated_at`. Success is `sent`;
   exhausted retries are `failed` (dead-letter); everything else stays
   `pending` with a future `next_attempt_at`.

An alert is never *lost* to a notification failure. The alert itself is already
committed; delivery is additive and observable.

## 2. Delivery semantics

### At-least-once

A delivery stays `pending` until the target acknowledges it. If Greywatch
crashes after sending but before committing the `sent` state, the delivery is
resent. Receivers should deduplicate on the payload's stable
`idempotency_key` (also sent as the `X-Greywatch-Delivery` header).

Work is durable: a process restart resumes from the outbox with no data loss.

### Retries and dead-lettering

Defaults:

| Setting | Env var | Default |
|---|---|---|
| Max attempts | `GREYWATCH_NOTIFY_MAX_ATTEMPTS` | `5` |
| Base backoff | `GREYWATCH_NOTIFY_BACKOFF_SECONDS` | `2` |
| Backoff factor | `GREYWATCH_NOTIFY_BACKOFF_FACTOR` | `2` |
| Max backoff | `GREYWATCH_NOTIFY_MAX_BACKOFF_SECONDS` | `300` |
| HTTP timeout | `GREYWATCH_NOTIFY_TIMEOUT_SECONDS` | `5` |
| Email digest window | `GREYWATCH_NOTIFY_DIGEST_SECONDS` | `300` |

After attempt *n* fails, the next attempt is scheduled at
`base × factor^(n-1)` seconds, capped at the maximum. When `attempts` reaches
`max_attempts`, the delivery moves to `failed` and is no longer retried. A
webhook succeeds on any `2xx`; every other status, timeout, or transport error
is a failure.

## 3. Webhook payload and signature

```json
{
  "schema_version": 1,
  "event": "alert.created",
  "idempotency_key": "alert-42-target-3",
  "target_id": 3,
  "alert": {
    "id": 42,
    "rule_id": "SSH_BRUTE_FORCE",
    "title": "Repeated SSH authentication failures",
    "severity": "high",
    "source_ip": "203.0.113.9",
    "dest_ip": null,
    "description": "Observed 5 failed SSH login attempts ...",
    "event_count": 5,
    "status": "open",
    "created_at": "2026-12-06T12:00:00+00:00",
    "last_triggered_at": "2026-12-06T12:00:00+00:00"
  }
}
```

Headers:

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |
| `User-Agent` | `Greywatch-Notify/1` |
| `X-Greywatch-Event` | `alert.created` (or `notification.test`) |
| `X-Greywatch-Delivery` | the stable idempotency key |
| `X-Greywatch-Signature` | `sha256=<hex>` when a webhook secret is configured |

The signature is `HMAC-SHA256(secret, raw_request_body)` rendered as
`sha256=<lowercase hex>`. Verify against the **raw bytes** before parsing:

```python
import hashlib, hmac

def verify(secret: bytes, body: bytes, header: str) -> bool:
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)
```

A webhook secret is stored on the target row but is **never returned by the
admin API**; responses only report `webhook.has_secret`.

## 4. Targets and routing

A target has:

| Field | Meaning |
|---|---|
| `type` | `webhook` or `email` |
| `enabled` | disabled targets are skipped at enqueue and at delivery |
| `min_severity` | `low`, `medium`, or `high` (a `critical` alert satisfies all) |
| `rule_ids` | `null` = every rule; otherwise an allow-list of `rule_id`s |
| `webhook.url` / `webhook.secret` | webhook destination / optional HMAC secret |
| `email.to` / `email.from` | recipient list / envelope sender |
| `digest_seconds` | per-target email digest window (overrides the env default) |

An alert is delivered to a target when it is enabled **and** its severity is at
least `min_severity` **and** its `rule_id` is in `rule_ids` (or `rule_ids` is
null). One outbox row is written per matching target; the unique index on
`(alert_id, target_id)` makes re-evaluation idempotent.

## 5. Email digests

Email deliveries are **batched**. When a target is due, the drainer collects
every pending delivery for that target and sends a single message listing all
of them, then marks them all sent (or applies the same failure/backoff to each).
A brute-force burst therefore yields one digest per drain window rather than one
message per event.

If SMTP is not configured, email deliveries are a **no-op**: they stay
`pending` with `attempts = 0` and no error, and the rest of the pipeline is
unaffected. Webhook and ingestion continue normally.

SMTP credentials are read from the environment only and are never persisted:

| Env var | Notes |
|---|---|
| `GREYWATCH_SMTP_HOST` | required to enable email |
| `GREYWATCH_SMTP_PORT` | default `587` |
| `GREYWATCH_SMTP_TLS` | `starttls` (default), `ssl`, or `none` |
| `GREYWATCH_SMTP_USERNAME` | optional; enables `AUTH` |
| `GREYWATCH_SMTP_PASSWORD` | env only, never stored |
| `GREYWATCH_SMTP_FROM` | envelope sender (also the default `email.from`) |
| `GREYWATCH_SMTP_TIMEOUT` | seconds, default `10` |

## 6. Configuration

### 6.1 Database targets (recommended)

Create targets through the admin API (section 7). The database is authoritative
whenever it contains at least one target.

### 6.2 Env-only minimal mode (single host)

If **no** database targets exist, Greywatch auto-provisions an env target on
the first matching alert:

| Env var | Effect |
|---|---|
| `GREYWATCH_WEBHOOK_URL` | provision an "env-webhook" target |
| `GREYWATCH_WEBHOOK_SECRET` | HMAC secret for that webhook |
| `GREYWATCH_SMTP_*` + `GREYWATCH_SMTP_TO` | provision an "env-email" target |

`GREYWATCH_SMTP_TO` is a comma-separated recipient list. As soon as you create
a target through the API, the env target is no longer used.

### 6.3 Runtime toggles

| Env var | Default | Meaning |
|---|---|---|
| `GREYWATCH_NOTIFY_WORKER` | `1` | set `0` to disable the background drainer |
| `GREYWATCH_NOTIFY_POLL_SECONDS` | `15` | worker polling interval |

### 6.4 Destination safety and secret storage

A webhook URL is a request Greywatch makes on the operator's behalf, so it is
treated as untrusted input (server-side request forgery, finding NOTIFY-001):

- **Scheme:** `https` only. `http` needs `GREYWATCH_NOTIFY_ALLOW_HTTP=1`.
- **Destination:** loopback, private (RFC 1918), carrier-grade NAT, link-local
  (including `169.254.169.254` cloud metadata), multicast and reserved
  addresses are refused, as are `localhost`, `*.local`, `*.internal`,
  single-label names and non-standard numeric spellings such as `2130706433`.
  `GREYWATCH_NOTIFY_ALLOW_PRIVATE_TARGETS=1` permits internal receivers.
- **No embedded credentials** (`https://user:pass@host`): use the webhook
  secret instead.
- **Checked twice:** when a target is created or updated (the API answers
  `400`) and again before every send. At send time the hostname is resolved,
  *every* answer must be public, and the request is pinned to the checked IP
  with the original `Host` header and TLS SNI, so DNS rebinding cannot swap
  the destination. Redirects are never followed. A blocked send is recorded in
  the delivery log as `blocked: ...`.

Webhook signing secrets are **encrypted at rest** with AES-256-GCM
(`gwenc:v1:` prefix in `notification_targets.webhook_secret`). The key comes
from `GREYWATCH_SECRET_KEY`, else `GREYWATCH_SECRET_KEY_FILE`, else a key file
created with mode `0600` next to the database (`greywatch-secret.key`).
Plaintext secrets from older versions are encrypted at startup. Back up the
key separately from the database: without it, stored secrets cannot be
recovered and deliveries to those targets fail with a visible error rather
than being sent unsigned.

## 7. Admin API

All routes are behind the standard trust boundary (shared token or loopback);
agent `gw_...` keys are denied. Success is `HTTP 200`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/admin/notifications` | list targets |
| `POST` | `/api/v1/admin/notifications` | create a target |
| `PATCH` | `/api/v1/admin/notifications/{id}` | update a target (partial) |
| `DELETE` | `/api/v1/admin/notifications/{id}` | delete a target and its deliveries |
| `GET` | `/api/v1/admin/notifications/{id}/deliveries` | delivery log |
| `POST` | `/api/v1/admin/notifications/test` | send a synthetic test alert |

Target representation (secrets never included):

```json
{
  "id": 3,
  "name": "soc-webhook",
  "type": "webhook",
  "enabled": true,
  "min_severity": "high",
  "rule_ids": ["SSH_BRUTE_FORCE"],
  "webhook": {"url": "https://soc.example/hooks/greywatch", "has_secret": true},
  "email": {"to": [], "from": null},
  "created_at": "2026-12-06T12:00:00+00:00",
  "updated_at": "2026-12-06T12:00:00+00:00"
}
```

Create a webhook:

```bash
curl -sS -X POST "$GREYWATCH_URL/api/v1/admin/notifications" \
  -H "Authorization: Bearer $GREYWATCH_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
        "name": "soc-webhook",
        "type": "webhook",
        "min_severity": "high",
        "webhook": {"url": "https://soc.example/hooks/greywatch", "secret": "REPLACE_ME"}
      }'
```

Create an email target:

```bash
curl -sS -X POST "$GREYWATCH_URL/api/v1/admin/notifications" \
  -H "Authorization: Bearer $GREYWATCH_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
        "name": "soc-email",
        "type": "email",
        "min_severity": "medium",
        "email": {"to": ["soc@example.net"], "from": "greywatch@example.net"},
        "digest_seconds": 300
      }'
```

List and test:

```bash
curl -sS "$GREYWATCH_URL/api/v1/admin/notifications" \
  -H "Authorization: Bearer $GREYWATCH_ADMIN_TOKEN"

curl -sS -X POST "$GREYWATCH_URL/api/v1/admin/notifications/test" \
  -H "Authorization: Bearer $GREYWATCH_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"id": 3}'
```

`POST .../test` returns `{"sent": <bool>, "delivery": {...}}`; the test delivery
is written to the same delivery log as real alerts.

Delivery log item:

```json
{
  "id": 91,
  "target_id": 3,
  "alert_id": 42,
  "status": "pending",
  "attempts": 2,
  "response_code": 503,
  "error": "HTTP 503",
  "created_at": "2026-12-06T12:00:00+00:00",
  "updated_at": "2026-12-06T12:00:10+00:00"
}
```

```http
GET /api/v1/admin/notifications/{id}/deliveries?limit=50&offset=0
```

returns `{"count": <page size>, "total": <all deliveries for the target>,
"deliveries": [...]}`, newest first.

## 8. Schema (migration v5 `notifications`)

| Table | Purpose |
|---|---|
| `notification_targets` | routing configuration (webhook secret, if any, lives here but is never returned) |
| `notification_outbox` | one durable queue row per `(alert, target)`; carries the serialized payload snapshot and `next_attempt_at` |
| `notification_deliveries` | observable delivery state: `status`, `attempts`, `response_code`, `error` |

`alert_id` is nullable so the admin "send test" path can exercise the real
transports without a corresponding alert. Migration v5 is applied by the
transactional runner (backup preflight + post-migration schema verification);
it has no automatic downgrade — restore a pre-migration backup instead.

## 9. Operational notes

- **A down target never blocks ingest.** Enqueue is a local insert; delivery is
  asynchronous. This is covered by a regression test that points a target at an
  unroutable address and asserts ingest latency and event/alert counts are
  unaffected.
- **Retries are bounded.** A permanently broken endpoint ends up `failed`
  instead of retrying forever.
- **Single writer discipline.** The drainer uses WAL, `busy_timeout`, and short
  transactions, matching the rest of the application.
- **Secrets.** Webhook secrets are never returned by the API; SMTP credentials
  are environment-only. Do not put secrets in URLs or query strings.
- **Receiver hygiene.** Verify `X-Greywatch-Signature` when a secret is set and
  deduplicate on `idempotency_key`.