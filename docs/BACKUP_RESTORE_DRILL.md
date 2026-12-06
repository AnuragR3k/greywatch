# Backup / Restore Drill

**Date executed:** 2026-12-06
**Executed against:** a byte-identical **copy** of a realistic Greywatch database
(9 tables, migration v4 applied, 394 events, 34 alerts, 33 incidents).
**Never executed against a live/production database.** The production file was
read once to make the copy; its SHA-256, size and mtime were unchanged
afterwards (see [Safety](#safety-notes)).

This drill exercises the tooling exactly as it exists on the branch — no script
was modified:

* `scripts/gw_db_backup.sh` — operator wrapper.
* `scripts/gw_db_backup.py` — the engine (SQLite online backup API).
* `scripts/gw_migrate` — migration/ledger + audit-chain inspection.

## Prerequisites

* Python 3 with the stdlib `sqlite3` module (`python3`). No third-party runtime
  packages are needed for the backup tool.
* The repository checked out at the root (commands below are run from there).
* A writable directory for the backup output (`GREYWATCH_BACKUP_DIR`), mode
  `0700`.
* The service must be **stopped** before a real restore. The tool never stops or
  starts `greywatch-api`; restore is not atomic across the database and its
  `-wal`/`-shm` sidecars.
* All commands are run with `GREYWATCH_DB` pointing at the **target copy**, never
  at a production path.

> **Never run a drill against the real database.** Copy it first, then set
> `GREYWATCH_DB` to the copy for the whole drill.

## Configuration used

| Variable | Value in this drill |
|---|---|
| `GREYWATCH_DB` | `/tmp/opencode/gw-drill/live/greywatch.db` (copy) |
| `GREYWATCH_BACKUP_DIR` | `/tmp/opencode/gw-drill/backups` |
| `GREYWATCH_BACKUP_RETENTION_DAYS` | (default `30`) |
| `GREYWATCH_DB_OWNER` | (unset) |
| `GREYWATCH_PYTHON` | `python3` |

## Step 0 — make the copy (read-only on the source)

```bash
DRILL=/tmp/opencode/gw-drill
mkdir -p "$DRILL/live" "$DRILL/backups"
cp -p /path/to/real/greywatch.db "$DRILL/live/greywatch.db"
chmod 600 "$DRILL/live/greywatch.db"
```

**Expected:** the copy's SHA-256 equals the source's.
**Observed:** source and copy both `2286821acbf766df1f168d4130b5b68df4d79e03dd56b0639852c124f277220f`.

## Step 1 — inspect the database copy

```bash
GREYWATCH_DB="$DRILL/live/greywatch.db" \
  python3 scripts/gw_migrate status "$DRILL/live/greywatch.db"
```

**Expected:** a `current` database with the full table set and ledger version 4.
**Observed:**

```
State: current
Tables: agents, alerts, api_keys, audit_log, collector_state, events, incident_events, incidents, schema_migrations
Applied version: 4
Latest version: 4
Ledger present: yes
```

## Step 2 — create a backup

```bash
export GREYWATCH_DB="$DRILL/live/greywatch.db"
export GREYWATCH_BACKUP_DIR="$DRILL/backups"
scripts/gw_db_backup.sh backup
```

**Expected:** a new `greywatch.db.<UTC timestamp>` file, mode `0600`, in a `0700`
directory; success only after `integrity_check` + `foreign_key_check` pass.
**Observed:**

```
Backup created: /tmp/opencode/gw-drill/backups/greywatch.db.20261206T133052Z
```

```
drwx------ backups/
-rw------- greywatch.db.20261206T133052Z
```

## Step 3 — verify the backup

```bash
scripts/gw_db_backup.sh verify "$DRILL/backups/greywatch.db.20261206T133052Z"
```

**Expected / observed:**

```
OK: /tmp/opencode/gw-drill/backups/greywatch.db.20261206T133052Z
```

## Step 4 — simulate damage on the copy

```bash
python3 - "$DRILL/live/greywatch.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("UPDATE events SET host='TAMPERED'")
con.execute("DELETE FROM alerts")
con.commit()
con.close()
PY
```

**Observed:** `events: 394  alerts: 0  tampered hosts: 394`.

## Step 5 — restore

```bash
scripts/gw_db_backup.sh restore "$DRILL/backups/greywatch.db.20261206T133052Z" --yes
```

**Expected:** the database is replaced; a verified pre-restore safety copy is
published next to it. Omitting `--yes` must be refused.
**Observed:**

```
Restore complete: /tmp/opencode/gw-drill/live/greywatch.db
Pre-restore copy: /tmp/opencode/gw-drill/live/greywatch.db.pre-restore.20261206T133100Z
```

The no-confirmation guard behaves as designed:

```bash
scripts/gw_db_backup.sh restore "$DRILL/backups/greywatch.db.20261206T133052Z"
# ERROR: restore replaces the database and requires --yes.
#        Stop greywatch-api first, then re-run with --yes.
```

## Step 6 — confirm the restored database

The acceptance gate is SQLite structural checking plus a content comparison
against the backup. Restore rewrites pages through the online backup API, so the
restored file is **content-identical, not byte-identical**, to the backup — the
logical content hash below is the meaningful check.

### `PRAGMA integrity_check` and `PRAGMA foreign_key_check`

```bash
python3 - "$DRILL/live/greywatch.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
print("integrity_check:", con.execute("PRAGMA integrity_check").fetchall())
print("foreign_key_check:", con.execute("PRAGMA foreign_key_check").fetchall())
con.close()
PY
```

**Expected:**
* `integrity_check` returns exactly one row, `[('ok',)]`.
* `foreign_key_check` returns **no rows** (`[]`) — any row is a violation.

**Observed:**

```
integrity_check: [('ok',)]
foreign_key_check: []
```

### Content and migration state

```bash
python3 scripts/gw_migrate verify           "$DRILL/live/greywatch.db"
python3 scripts/gw_migrate audit-verify     "$DRILL/live/greywatch.db"
```

**Observed:**

```
OK: database at /tmp/opencode/gw-drill/live/greywatch.db is current
OK: audit chain at /tmp/opencode/gw-drill/live/greywatch.db is valid (0 records)
```

Row counts and the logical content hash of the restored database equal the
backup's:

```
backup   tables: {events: 394, alerts: 34, incidents: 33, incident_events: 389, schema_migrations: 4, ...}
restored tables: {events: 394, alerts: 34, incidents: 33, incident_events: 389, schema_migrations: 4, ...}
table counts equal: True
logical content hash equal: True  (3e77441f6984770abf3ae361029518953fd370cca8e60e15e398d67c5a63b1e3)
```

The damaged state is gone: `tampered hosts: 0`, `alerts: 34`.

## Quick-reference: how to confirm any restored DB

```bash
# 1. Structural checks — both must pass.
python3 - <<'PY'
import sqlite3
con = sqlite3.connect("/path/to/restored.db")
assert con.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity_check failed"
assert con.execute("PRAGMA foreign_key_check").fetchall() == [], "foreign_key_check failed"
print("integrity_check: ok; foreign_key_check: ok")
con.close()
PY

# 2. The tool's own verifier (also used by the restore path).
scripts/gw_db_backup.sh verify /path/to/restored.db

# 3. Migrations are current and the audit chain is intact.
python3 scripts/gw_migrate verify       /path/to/restored.db
python3 scripts/gw_migrate audit-verify /path/to/restored.db
```

## Safety notes

* The production database was never opened read-write and never replaced. Only a
  filesystem copy was used for the drill.
* Before drill: `SHA-256 2286821acbf766df1f168d4130b5b68df4d79e03dd56b0639852c124f277220f`,
  size `352256`, mtime `1796487110`.
* After drill: identical SHA-256, size and mtime; no `-wal`/`-shm` sidecars were
  created next to it.
* Real restores must be done with `greywatch-api` **stopped**, as the tool does
  not manage the service.

## Result

**PASS.** A realistic database copy was backed up, verified, damaged, restored,
and confirmed content-identical to the backup with `integrity_check`,
`foreign_key_check`, the tool's `verify`, `gw_migrate verify`, and
`gw_migrate audit-verify` all clean.
