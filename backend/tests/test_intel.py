"""Source-IP enrichment: scope, GeoIP/ASN, blocklists, history, API, Sigma, fetch."""

from __future__ import annotations

import gzip
import json
import shutil
import sqlite3
import sys
from datetime import date, datetime
from pathlib import Path

import pytest

from backend.app import intel, notify, siem, sigma
from backend.app.migration_state import ensure_database_file_exists
from backend.app.migrations.runner import migrate

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "intel"
REPO_ROOT = Path(__file__).resolve().parents[2]
TOR_IP = "185.220.101.5"
LISTED_IP = "45.155.205.233"


@pytest.fixture
def intel_dir(tmp_path, monkeypatch):
    directory = tmp_path / "intel"
    shutil.copytree(FIXTURES, directory, ignore=shutil.ignore_patterns("*.py"))
    monkeypatch.setenv("GREYWATCH_INTEL_DIR", str(directory))
    intel.reset()
    return directory


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "intel.db"
    monkeypatch.setenv("GREYWATCH_DB", str(path))
    monkeypatch.setenv("GREYWATCH_REQUIRE_BACKUP", "0")
    monkeypatch.setenv("GREYWATCH_NOTIFY_WORKER", "0")
    ensure_database_file_exists(path)
    migrate(str(path))
    return path


def _line(ip: str, *, user: str = "root", ok: bool = False, index: int = 0) -> str:
    stamp = datetime.now().strftime("%b %d %H:%M:%S")
    verb = "Accepted password" if ok else "Failed password"
    return f"{stamp} web-01 sshd[{4000 + index}]: {verb} for {user} from {ip} port {50000 + index} ssh2"


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "ip, scope",
    [
        ("8.8.8.8", "public"),
        ("2001:4860:4860::8888", "public"),
        ("10.1.2.3", "private"),
        ("192.168.0.9", "private"),
        ("fd00::1", "private"),
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("169.254.1.1", "link_local"),
        ("fe80::1", "link_local"),
        ("100.64.3.4", "cgnat"),
        ("203.0.113.10", "documentation"),
        ("2001:db8::5", "documentation"),
        ("224.0.0.1", "multicast"),
        ("0.0.0.0", "reserved"),
        ("240.0.0.1", "reserved"),
    ],
)
def test_scope_classification(ip, scope):
    assert intel.scope_of(intel.parse_ip(ip)) == scope


@pytest.mark.parametrize("value", [None, "", "-", "not-an-ip", "999.1.1.1"])
def test_invalid_values_have_no_enrichment(value, intel_dir):
    assert intel.lookup(value) is None
    assert intel.compact(value) is None


def test_ipv4_mapped_ipv6_is_looked_up_as_ipv4(intel_dir):
    assert intel.lookup("::ffff:8.8.8.8")["country_code"] == "US"


# --------------------------------------------------------------------------- #
# Lookup
# --------------------------------------------------------------------------- #


def test_geo_asn_and_lists(intel_dir):
    google = intel.lookup("8.8.8.8")
    assert (google["country_code"], google["country"], google["continent"]) == ("US", "United States", "North America")
    assert (google["asn"], google["as_org"]) == (15169, "Google LLC")
    assert google["lists"] == [] and not google["listed"] and not google["tor"]

    tor = intel.lookup(TOR_IP)
    assert tor["tor"] and not tor["listed"]
    assert tor["lists"] == [{"id": "tor_exits", "label": "Tor exit node"}]

    bad = intel.lookup(LISTED_IP)
    assert bad["listed"] and bad["lists"][0]["id"] == "firehol_level1"
    assert intel.lookup("2001:4860:4860::8888")["asn"] == 15169


def test_non_public_addresses_are_never_reported_as_listed(intel_dir):
    """FireHOL Level 1 contains bogons; internal hosts must not look malicious."""
    for ip in ("10.20.30.40", "203.0.113.10"):
        result = intel.lookup(ip)
        assert result["lists"] == [] and not result["listed"]
        assert result["country_code"] is None


def test_unknown_public_ip_is_clean_not_missing(intel_dir):
    result = intel.lookup("1.1.1.1")
    assert result["scope"] == "public" and result["country_code"] is None and result["lists"] == []


def test_without_data_only_scope_is_known(tmp_path, monkeypatch):
    monkeypatch.setenv("GREYWATCH_INTEL_DIR", str(tmp_path / "missing"))
    result = intel.lookup("8.8.8.8")
    assert result["scope"] == "public" and result["country_code"] is None
    assert intel.store().has_data is False


def test_disabled_flag_skips_lookups(intel_dir, monkeypatch):
    monkeypatch.setenv("GREYWATCH_INTEL_ENABLED", "0")
    assert intel.lookup(LISTED_IP)["lists"] == []


def test_blocklist_parsing_merging_and_ipv6(tmp_path):
    path = tmp_path / "custom.netset"
    path.write_text(
        "# header\n"
        "1.2.3.0/24\n"
        "1.2.3.128/25   ; overlapping\n"
        "1.2.4.0/24 # adjacent, merged\n"
        "garbage line\n"
        "\n"
        "2001:db8:1::/48\n"
        "9.9.9.9\n"
    )
    blocklist = intel.Blocklist.load(path)
    assert blocklist.entries == 5
    assert blocklist._starts[4] == [int(intel.parse_ip("1.2.3.0")), int(intel.parse_ip("9.9.9.9"))]
    for ip, expected in [
        ("1.2.3.1", True), ("1.2.4.255", True), ("1.2.5.0", False),
        ("9.9.9.9", True), ("9.9.9.10", False), ("1.2.2.255", False),
        ("2001:db8:1::42", True), ("2001:db8:2::1", False),
    ]:
        assert (intel.parse_ip(ip) in blocklist) is expected, ip


def test_new_files_are_picked_up_without_restart(intel_dir, monkeypatch):
    monkeypatch.setattr(intel, "RECHECK_SECONDS", 0.0)
    assert intel.lookup("9.9.9.9")["lists"] == []
    (intel_dir / "blocklist_de_ssh.ipset").write_text("9.9.9.9\n")
    hit = intel.lookup("9.9.9.9")
    assert hit["lists"] == [{"id": "blocklist_de_ssh", "label": "blocklist.de SSH"}]
    assert hit["listed"]


def test_corrupt_database_is_reported_not_fatal(intel_dir):
    (intel_dir / "dbip-country-lite.mmdb").write_bytes(b"not a database")
    intel.reset()
    status = intel.store().status()
    assert status["geo"] is None
    assert any("dbip-country-lite.mmdb" in error for error in status["errors"])
    assert intel.lookup("8.8.8.8")["asn"] == 15169  # ASN still works


def test_status_reports_sources_and_attribution(intel_dir):
    status = intel.store().status()
    assert status["geo"]["type"] == "DBIP-Country-Lite"
    assert status["asn"]["file"] == "dbip-asn-lite.mmdb"
    assert {item["id"] for item in status["lists"]} == {"firehol_level1", "tor_exits"}
    assert status["attribution"] == [{"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}]
    assert intel._attribution("GeoLite2-City")["url"] == "https://www.maxmind.com"


def test_history_counts_local_activity(db, intel_dir):
    siem.ingest_lines([_line(LISTED_IP, user=u, index=i) for i, u in enumerate(["a", "b", "a"])])
    with siem._connection() as connection:
        seen = intel.history(connection, LISTED_IP)
        unseen = intel.history(connection, "8.8.8.8")
    assert seen["events"] == 3 and seen["distinct_usernames"] == 2
    assert seen["event_types"] == {"ssh_login_failed": 3}
    assert unseen["events"] == 0 and unseen["first_seen"] is None


# --------------------------------------------------------------------------- #
# API, webhooks, Sigma
# --------------------------------------------------------------------------- #


def test_api_enriches_alerts_incidents_and_ip_lookups(db, intel_dir, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    monkeypatch.setenv("GREYWATCH_API_TOKEN", "intel-token")
    headers = {"Authorization": "Bearer intel-token"}
    lines = [_line(LISTED_IP, index=i) for i in range(5)] + [_line(LISTED_IP, ok=True, index=9)]
    with TestClient(app) as client:
        assert client.post("/api/v1/events/ingest", headers=headers, json={"lines": lines}).status_code == 200

        alerts = client.get("/api/v1/alerts", headers=headers).json()["alerts"]
        assert alerts[0]["source_intel"]["country_code"] == "NL"
        assert alerts[0]["source_intel"]["listed"] is True

        detail = client.get(f"/api/v1/alerts/{alerts[0]['id']}", headers=headers).json()
        assert detail["alert"]["source_intel"]["asn"] == 204957
        assert detail["source_history"]["events"] == 6
        assert detail["evidence_events"][0]["source_intel"]["country_code"] == "NL"

        incidents = client.get("/api/v1/incidents", headers=headers).json()["incidents"]
        assert incidents and incidents[0]["source_intel"]["listed"] is True
        incident = client.get(f"/api/v1/incidents/{incidents[0]['id']}", headers=headers).json()
        assert incident["source_history"]["events"] == 6

        ip = client.get(f"/api/v1/intel/ip/{TOR_IP}", headers=headers).json()
        assert ip["tor"] is True and ip["attribution"][0]["text"] == "IP Geolocation by DB-IP"
        assert ip["history"]["events"] == 0
        assert client.get("/api/v1/intel/ip/nope", headers=headers).status_code == 400
        assert client.get("/api/v1/intel/status", headers=headers).json()["geo"]["type"] == "DBIP-Country-Lite"
        assert client.get("/api/v1/intel/status").status_code == 401


def test_local_alerts_have_no_enrichment(db, intel_dir):
    from backend.app.main import _with_intel

    rows = _with_intel([{"source_ip": "-"}, {"source_ip": "10.0.0.5"}])
    assert rows[0]["source_intel"] is None
    assert rows[1]["source_intel"]["scope"] == "private"


def test_webhook_payload_carries_source_intel(db, intel_dir):
    notify.create_target({"name": "hook", "type": "webhook", "webhook": {"url": "https://example.com/h"}})
    siem.ingest_lines([_line(LISTED_IP, index=i) for i in range(5)])
    row = sqlite3.connect(db).execute("SELECT payload FROM notification_outbox").fetchone()
    payload = json.loads(row[0])
    assert payload["alert"]["source_intel"]["listed"] is True
    assert payload["alert"]["source_intel"]["as_org"] == "Example Bulletproof Hosting"


def test_sigma_intel_fields(intel_dir):
    import yaml

    rule = sigma.compile_rule(
        yaml.safe_load(
            "title: t\nlogsource: {product: linux, service: sshd}\n"
            "detection:\n  s:\n    source_country: [NL, RU]\n    source_lists: firehol_level1\n"
            "    source_asn|gt: 200000\n  condition: s\n"
        ),
        Path("t.yml"),
    )
    assert rule.requires_intel is True
    listed = sigma.EventView({"event_type": "ssh_login_failed", "source_ip": LISTED_IP, "raw_message": "x"})
    clean = sigma.EventView({"event_type": "ssh_login_failed", "source_ip": "8.8.8.8", "raw_message": "x"})
    local = sigma.EventView({"event_type": "ssh_login_failed", "source_ip": None, "raw_message": "x"})
    assert rule.matches(listed) and not rule.matches(clean) and not rule.matches(local)
    plain = sigma.compile_rule(
        yaml.safe_load("title: t\nlogsource: {product: linux}\ndetection:\n  s: [x]\n  condition: s\n"),
        Path("p.yml"),
    )
    assert plain.requires_intel is False


def test_bundled_intel_rule_fires_on_tor_login(db, intel_dir, monkeypatch):
    monkeypatch.setenv("GREYWATCH_SIGMA_ENABLED", "1")
    monkeypatch.delenv("GREYWATCH_SIGMA_RULES_DIR", raising=False)
    sigma.reload()
    clean = siem.ingest_lines([_line("8.8.8.8", user="deploy", ok=True)])
    assert "SIGMA_GW_SSH_LOGIN_FROM_THREAT_INTEL_IP" not in {a["rule_id"] for a in clean["alerts"]}
    result = siem.ingest_lines([_line(TOR_IP, user="deploy", ok=True, index=1)])
    fired = [a for a in result["alerts"] if a["rule_id"] == "SIGMA_GW_SSH_LOGIN_FROM_THREAT_INTEL_IP"]
    assert len(fired) == 1 and fired[0]["severity"] == "critical"


def test_intel_rules_are_flagged_in_the_rules_api(db, monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    monkeypatch.setenv("GREYWATCH_SIGMA_ENABLED", "1")
    monkeypatch.delenv("GREYWATCH_SIGMA_RULES_DIR", raising=False)
    monkeypatch.setenv("GREYWATCH_INTEL_DIR", str(tmp_path / "empty"))
    with TestClient(app) as client:
        body = client.get("/api/v1/rules").json()
    assert body["intel_available"] is False
    flagged = {r["id"] for r in body["sigma"] if r["requires_intel"]}
    assert flagged == {"SIGMA_GW_SSH_LOGIN_FROM_THREAT_INTEL_IP", "SIGMA_GW_IDS_ALERT_FROM_BLOCKLISTED_SOURCE"}


# --------------------------------------------------------------------------- #
# scripts/intel_fetch.py
# --------------------------------------------------------------------------- #


@pytest.fixture
def fetch_module(monkeypatch):
    monkeypatch.syspath_prepend(str(REPO_ROOT / "scripts"))
    sys.modules.pop("intel_fetch", None)
    import intel_fetch

    return intel_fetch


def test_months_roll_over_the_year(fetch_module):
    assert fetch_module._months(date(2027, 1, 3)) == ["2027-01", "2026-12"]
    assert fetch_module._months(date(2026, 12, 11)) == ["2026-12", "2026-11"]


def test_fetch_dbip_falls_back_to_last_month_and_validates(tmp_path, fetch_module, monkeypatch):
    calls = []

    def fake_download(url, target):
        calls.append(url)
        if "2026-12" in url:
            raise OSError("not published yet")
        with gzip.open(target, "wb") as out:
            out.write((FIXTURES / "dbip-country-lite.mmdb").read_bytes())

    monkeypatch.setattr(fetch_module, "_download", fake_download)
    message = fetch_module.fetch_dbip(tmp_path, "country", date(2026, 12, 11))
    assert "2026-11" in message and "DBIP-Country-Lite" in message
    assert calls[0].endswith("dbip-country-lite-2026-12.mmdb.gz")
    assert (tmp_path / "dbip-country-lite.mmdb").read_bytes() == (FIXTURES / "dbip-country-lite.mmdb").read_bytes()


def test_bad_download_never_replaces_a_good_file(tmp_path, fetch_module, monkeypatch):
    good = tmp_path / "dbip-asn-lite.mmdb"
    good.write_bytes(b"previous good database")

    def corrupt(url, target):
        with gzip.open(target, "wb") as out:
            out.write(b"<html>rate limited</html>")

    monkeypatch.setattr(fetch_module, "_download", corrupt)
    with pytest.raises(RuntimeError, match="DB-IP asn"):
        fetch_module.fetch_dbip(tmp_path, "asn", date(2026, 12, 11))
    assert good.read_bytes() == b"previous good database"


def test_fetch_list_rejects_empty_lists(tmp_path, fetch_module, monkeypatch):
    monkeypatch.setattr(fetch_module, "_download", lambda url, target: target.write_text("# nothing\n"))
    with pytest.raises(RuntimeError, match="no entries"):
        fetch_module.fetch_list(tmp_path, "tor_exits.ipset")
    assert not (tmp_path / "tor_exits.ipset").exists()

    monkeypatch.setattr(fetch_module, "_download", lambda url, target: target.write_text("1.2.3.4\n5.6.7.0/24\n"))
    assert fetch_module.fetch_list(tmp_path, "tor_exits.ipset") == "tor_exits.ipset (2 entries)"
