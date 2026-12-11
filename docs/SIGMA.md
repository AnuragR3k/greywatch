# Sigma rules

Greywatch runs [Sigma](https://sigmahq.io) rules natively. Drop a `.yml` file in
`rules/sigma/`, reload, and it detects. There is no converter and no query
backend: the YAML is compiled in-process and evaluated in the same ingest
transaction as the built-in rules.

It ships with **144 rules** out of the box:

| Pack | Rules | What it covers |
|---|---|---|
| `rules/sigma/greywatch/` | 10 | Rules written for Greywatch's own events: SSH password spraying, root SSH logins, successful SSH logins from blocklisted or Tor addresses, sudo root shells, GTFOBins escapes, sudo access to `/etc/shadow`/sudoers, Suricata exploit/C2 signatures, IDS alerts from blocklisted sources, reverse-shell ports, Tor and DNS-tunnelling lookups |
| `rules/sigma/sigmahq/` | 134 | Every [SigmaHQ](https://github.com/SigmaHQ/sigma) rule (Linux, network, emerging threats) that Greywatch can evaluate at level `medium` or above: 26 Linux rules (reverse shells, privileged user creation, log tampering, sshd/sudo/PwnKit exploits), 71 web exploitation rules for specific CVEs and 25 proxy/C2 rules over Suricata HTTP, and 12 DNS/network rules (Cobalt Strike, malware and crypto-mining domains) |

## How it works

```text
raw line / journal record / eve.json
        |
   parsers (sshd, sudo, PAM, Suricata)  --no match-->  Sigma pre-check
        |                                                 | matches a rule?
        v                                                 v yes: store as linux_log
     events table  <--------------------------------------+
        |
   built-in rules + Sigma rules (same transaction)
        |
     alerts  --  alert_evidence (exact matched event ids)
```

* **Rule ids.** Each file becomes `SIGMA_<FILE_NAME>` in the rule registry,
  for example `gw_ssh_root_login.yml` becomes `SIGMA_GW_SSH_ROOT_LOGIN`. Alerts,
  notification routing (`rule_ids`), retention and the console treat it like any
  built-in rule.
* **Evidence.** A Sigma condition cannot be rewritten as one SQL time window,
  so a Sigma alert records the exact events that matched in `alert_evidence`
  (migration v6). Opening the alert shows those raw events, and retention never
  deletes them while the alert is open. If you delete the rule file later,
  its alerts keep their evidence.
* **One alert per source.** Matches group into one open alert per rule and
  source IP, or per account/host for local events. New matches add evidence to
  the open alert instead of creating duplicates.
* **Raw log lines.** Most SigmaHQ Linux rules are keyword searches over raw
  syslog text. Greywatch's parsers only understand sshd/sudo/PAM/useradd, and
  used to drop everything else. Now a line no parser recognizes is checked
  against the loaded rules first: **only lines that match a rule are stored**
  (as `linux_log` events), so the event table does not fill with noise.
* **Errors are contained.** A rule that throws while evaluating is logged and
  skipped for that batch; ingestion is never rolled back because of a rule.

## What is supported

Greywatch either evaluates a rule completely or skips it with a reason. It
never loads a rule that could silently never fire.

### Log sources

| Sigma `logsource` | Greywatch events |
|---|---|
| `product: linux` (no service) | every Linux event, including `linux_log` raw lines |
| `service: sshd` | `ssh_login_failed`, `ssh_invalid_user`, `ssh_login_success`, raw `sshd` lines |
| `service: sudo` | `sudo_command`, `sudo_session_*`, raw `sudo` lines |
| `service: auth` | all auth events and raw lines from login, su, useradd, passwd, polkit ... |
| `service: syslog` | every Linux event |
| `service: <program>` (cron, vsftpd, clamav, guacamole ...) | raw lines tagged with that program |
| `product: suricata` | all Suricata events |
| `category: ids` | `suricata_alert` |
| `category: firewall` | `suricata_flow` |
| `category: dns` | `suricata_dns` |
| `category: proxy` / `webserver` | `suricata_http` |

Skipped with a reason: Windows, macOS, cloud and vendor products, Zeek;
`process_creation`, `file_event` and other host categories; `auditd`.
Greywatch does not collect that telemetry.

### Detection

* Maps (fields AND), lists of maps (OR), keyword lists (search the raw message),
  `null`, numbers.
* String matching is **case-insensitive** with `*` and `?` wildcards (`\*` for a
  literal star), as the Sigma specification requires.
* Modifiers: `contains`, `startswith`, `endswith`, `all`, `re` (+ `i`, `m`, `s`),
  `cidr`, `gt`, `gte`, `lt`, `lte`, `exists`, `cased`.
* Conditions: `and`, `or`, `not`, parentheses, `1 of`, `any of`, `all of`,
  `N of` with wildcards, and `them` (which excludes `_`-prefixed searches). A
  list of conditions means OR.
* Aggregation: `| count() > N` and `| count(field) by group >= N` (distinct
  values), using `timeframe` (`30s`, `5m`, `1h`, `1d`; default `5m`, max `7d`).
  The window is measured in **event time** and spans ingest batches.

Skipped with a reason: correlation documents, `near`, `sum`/`min`/`max`/`avg`,
`base64`/`base64offset`/`windash` modifiers, rule collections (`action:`),
`status: deprecated`/`unsupported`.

### Fields

Greywatch event fields can be used directly: `event_type`, `username`,
`source_ip`, `dest_ip`, `src_port`, `dest_port`, `proto`, `host`, `program`,
`signature`, `signature_id`, `category`, `severity`, `raw_message`, `source`,
`timestamp`.

Common Sigma, ECS and Windows-style names are mapped to them:

| You write | Greywatch reads |
|---|---|
| `User`, `user.name`, `TargetUserName` | `username` |
| `SourceIp`, `src_ip`, `source.ip`, `ClientIP` | `source_ip` |
| `DestinationIp`, `dst_ip` / `DestinationPort`, `dst_port` | `dest_ip` / `dest_port` |
| `Hostname`, `ComputerName`, `host.name` | `host` |
| `Message`, `msg` | `raw_message` |
| `process`, `ProcessName`, `SYSLOG_IDENTIFIER` | `program` (from the syslog tag) |
| `alert.signature`, `alert.signature_id`, `alert.category` | Suricata alert fields |

Network rules can also read the raw Suricata EVE JSON:

| You write | EVE |
|---|---|
| `query`, `answer`, `record_type` | `dns.rrname` / `dns.queries[].rrname`, answers, `rrtype` |
| `c-uri`, `cs-uri` | `http.url` |
| `cs-uri-stem`, `cs-uri-query`, `c-uri-extension` | derived from `http.url` |
| `cs-host`, `c-useragent`, `cs-method`, `sc-status`, `cs-referer` | `http.hostname`, `http.http_user_agent`, ... |
| `sni`, `ja3`, `ja3s` | `tls.sni`, `tls.ja3.hash`, `tls.ja3s.hash` |
| any `dns.*`, `http.*`, `tls.*`, `alert.*`, `flow.*` ... path | that EVE field (arrays are searched element-wise) |

Source-IP enrichment ([docs/INTEL.md](INTEL.md)) is available on every event
with a source IP:

| Field | Value |
|---|---|
| `source_country` / `source_country_name` | ISO code (`NL`) / name |
| `source_asn`, `source_as_org` | `204957`, network owner |
| `source_lists` | ids of matching blocklists (`firehol_level1`, `tor_exits` ...) |
| `source_listed`, `source_tor` | `true` / `false` |
| `source_scope` | `public`, `private`, `loopback`, `cgnat`, `documentation` ... |

Rules that use these are marked *uses threat intel* in the console, or
*needs threat intel* when no GeoIP/blocklist data is installed, because they
cannot fire until it is.

A field outside these lists makes the rule skipped
(`field 'CommandLine' is not available in Greywatch events`).

## Writing a rule

```yaml
title: SSH Password Spraying From One Source
id: 185a6e3e-c6b8-4e69-96f1-035ba1f2d1cf
status: stable
description: One source failed SSH logins for many different accounts.
tags:
    - attack.credential-access
    - attack.t1110.003          # becomes the alert's ATT&CK mapping
logsource:
    product: linux
    service: sshd
detection:
    selection:
        event_type:
            - ssh_login_failed
            - ssh_invalid_user
    timeframe: 10m
    condition: selection | count(username) by source_ip >= 5
level: high                     # informational/low -> low, critical -> critical
```

Test it offline against a log file before deploying it. Auth/syslog lines and
Suricata `eve.json` lines can be mixed:

```console
$ python -m backend.app.sigma test rules/sigma/greywatch/gw_ssh_password_spraying.yml sample-logs/ssh-auth.log
6 event(s) parsed, 1 rule(s), 1 alert(s)

ALERT SIGMA_GW_SSH_PASSWORD_SPRAYING  source_ip=203.0.113.10  events=5, count=5
      sshd[4105]: Failed password for deploy from 203.0.113.10 port 54005 ssh2
```

Then check that everything loads, and reload without restarting:

```bash
python -m backend.app.sigma validate --strict          # exit 1 if any rule is skipped
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/api/v1/rules/reload
```

The console's **Settings → Detection rules** page has the same reload button,
lists every rule with its ATT&CK techniques and open alerts, and shows each
skipped file with its reason.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `GREYWATCH_SIGMA_ENABLED` | `1` | `0` turns Sigma off (built-in rules keep running) |
| `GREYWATCH_SIGMA_RULES_DIR` | `rules/sigma` | rule files or directories, separated by `:` (searched recursively) |

To add your own rules next to the bundled pack:
`GREYWATCH_SIGMA_RULES_DIR=/opt/greywatch/rules/sigma:/etc/greywatch/sigma`.
In Docker, mount your directory and set the same variable (see
`docker-compose.yml`).

To catch raw lines from more programs, include them in the journal collector's
identifiers, for example
`GREYWATCH_JOURNAL_IDENTIFIERS=sshd,sudo,useradd,adduser,bash,cron`.

## API

| Route | |
|---|---|
| `GET /api/v1/rules` | `{ builtin[], sigma[], sigma_status: { enabled, loaded, skipped[{file, reason}], directories[] } }` |
| `POST /api/v1/rules/reload` | re-reads the rule directories; recorded in the audit log as `sigma_rules_reloaded` |

Both sit behind the normal trust boundary (shared token or loopback). Agent
keys cannot reach them. File paths are reported relative to the repository,
never as absolute host paths.

## Updating the SigmaHQ pack

```bash
python3 scripts/sigma_sync.py                       # clones SigmaHQ
python3 scripts/sigma_sync.py --source ~/src/sigma  # or use a checkout
python3 scripts/sigma_sync.py --min-level high      # stricter pack
```

The script copies only rules that load in Greywatch, byte-for-byte, and writes
the source commit into `rules/sigma/sigmahq/README.md`. SigmaHQ rules are
licensed under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License);
the unmodified files keep their `author` and `references`, which is the
attribution the license asks for.

## Limits

* Rule files over 256 KiB and more than 2,000 rules are refused.
* Log text is attacker-controlled, so wildcard matching is linear-time
  (no regex backtracking) and each value is capped at 16 KiB before matching.
  `|re` patterns come from the rule author and use Python's regex engine on
  that capped text, so review third-party `|re` rules before loading them.
* Aggregation windows longer than 7 days are refused. Matches older than two
  windows are pruned as new events arrive.
* Syslog timestamps have no year. Like the rest of Greywatch, raw lines are
  assumed to be from the current year.
* Raw lines that no rule matches are not stored. That is deliberate, but it
  means a rule added later cannot match lines that arrived before it.
