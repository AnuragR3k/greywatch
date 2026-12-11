# Detection rule reference

This directory documents Greywatch's detection rules. The executable source of
truth is the registry in [`backend/app/rules.py`](../backend/app/rules.py):
each `Rule` declares its id, severity, MITRE ATT&CK technique, detection
threshold/window, incident key, and evidence query. Detection, the alert-detail
evidence view, and retention protection all read from that one definition.

Adding a rule means declaring a `Rule` and calling `register_rule(...)` there —
no new branch in `siem.get_alert_detail()`.

| Rule | ATT&CK | Severity | Threshold / window | Incident key | Evidence |
|---|---|---|---|---|---|
| `SSH_BRUTE_FORCE` | T1110 | high | 5 failed logins / 5 min | source IP | `ssh_login_failed` from that IP in the window |
| `SURICATA_ALERT` | T1046 | per-event | 1 alert; 60 min aggregation | signature id/signature + network 5-tuple | `suricata_alert` events over the alert lifetime |
| `SUDO_ABUSE` | T1548.003 | high | 3 sudo failures / 5 min, or 10 sudo commands / 5 min | account | sudo `pam_auth_failed` + `sudo_command` events |
| `NEW_USER_CREATED` | T1136.001 | medium | 1 `user_created` event / 5 min | account | `user_created` events |
| `SSH_LOGIN_NEW_SOURCE` | T1078 / T1021.004 | medium | first successful login from an IP / 5 min evidence | source IP | `ssh_login_success` from that IP |
| `PORT_SCAN` | T1046 | medium | 15 distinct destination ports / 5 min | source IP | `suricata_flow` events from that IP |
| `PAM_AUTH_FAILURE_BURST` | T1110 | high | 5 non-sudo PAM failures / 5 min | account | non-sudo `pam_auth_failed` events |

## Notes

* **Local (no network source) rules** — `SUDO_ABUSE`, `NEW_USER_CREATED`, and
  `PAM_AUTH_FAILURE_BURST` — store the affected account in `alerts.category`
  and the shared sentinel `alerts.source_ip = "-"` (the syslog convention for an
  absent field). The `alerts` table has no `username` column.
* **`SSH_LOGIN_NEW_SOURCE`** suppresses its own cold start: the first successful
  login on record establishes the baseline, and a new source only alerts once a
  baseline of prior successful logins exists.
* `SSH_BRUTE_FORCE_THEN_SUCCESS` is a correlation rule that raises an
  *incident* (not an alert); it is implemented in `siem.py` because it joins
  two event types rather than querying one rule's evidence.

## Testing

* `backend/tests/test_rules_registry.py` — rule metadata, ATT&CK mapping, and
  evidence-spec semantics.
* `backend/tests/test_rules_new.py` — each new rule: fires at threshold, stays
  quiet below, evidence correctness, per-key isolation, and cross-rule
  separation.
* Existing SSH/Suricata evidence regressions remain in
  `backend/tests/test_siem.py`, `test_suricata.py`, and `test_retention.py`.
## Sigma rules

Everything under [`sigma/`](sigma/) is loaded as a Sigma rule and registered
as `SIGMA_<FILE_NAME>`:

* [`sigma/greywatch/`](sigma/greywatch/) contains rules written against
  Greywatch's own events (MIT, like the rest of the project).
* [`sigma/sigmahq/`](sigma/sigmahq/) contains SigmaHQ rules vendored by
  `scripts/sigma_sync.py` under the Detection Rule License 1.1 (see its README).

See [`docs/SIGMA.md`](../docs/SIGMA.md) for supported syntax, field mapping and
how to write and test a rule.
