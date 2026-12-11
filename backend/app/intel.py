"""Source IP enrichment: scope, GeoIP, ASN, threat-intel blocklists, history.

Every alert in Greywatch starts with a source IP. This module answers the
first questions an analyst asks about it -- *where is it, who owns it, is it
known-bad, have we seen it before* -- locally, with no API keys and no
per-lookup network calls.

Sources (all optional, read from ``GREYWATCH_INTEL_DIR``)
--------------------------------------------------------
* **GeoIP**: a MaxMind-format database. Auto-detected in this order:
  ``dbip-city-lite.mmdb``, ``dbip-country-lite.mmdb`` (DB-IP Lite, CC BY 4.0,
  free without an account), ``GeoLite2-City.mmdb``, ``GeoLite2-Country.mmdb``.
* **ASN**: ``dbip-asn-lite.mmdb`` or ``GeoLite2-ASN.mmdb``.
* **Blocklists**: every ``*.netset`` / ``*.ipset`` file (one IP or CIDR per
  line, ``#`` comments), e.g. FireHOL Level 1, Tor exit nodes, blocklist.de.

``python3 scripts/intel_fetch.py`` downloads all of these. Files are picked up
without a restart: the directory is re-checked at most once a minute.

Scope (always available)
------------------------
Private, loopback, link-local, carrier-grade NAT, documentation, multicast and
reserved addresses are classified without any data files. Only *public*
addresses are looked up in GeoIP and blocklists -- FireHOL Level 1 contains
the "fullbogons" ranges, so checking a 10.x address against it would wrongly
flag every internal host.
"""

from __future__ import annotations

import bisect
import ipaddress
import logging
import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

logger = logging.getLogger("greywatch.intel")

GEO_FILES = (
    "dbip-city-lite.mmdb",
    "dbip-country-lite.mmdb",
    "GeoLite2-City.mmdb",
    "GeoLite2-Country.mmdb",
)
ASN_FILES = ("dbip-asn-lite.mmdb", "GeoLite2-ASN.mmdb")
LIST_SUFFIXES = (".netset", ".ipset")
MAX_LIST_BYTES = 64 * 1024 * 1024
RECHECK_SECONDS = 60.0

#: Friendly names for well-known lists; anything else uses its file stem.
KNOWN_LISTS = {
    "firehol_level1": ("FireHOL Level 1", "Attack sources: Spamhaus DROP, DShield, Feodo C2, bogons"),
    "firehol_level2": ("FireHOL Level 2", "Attacks seen in the last 48 hours"),
    "tor_exits": ("Tor exit node", "Traffic relayed through the Tor network"),
    "blocklist_de_ssh": ("blocklist.de SSH", "Reported for SSH brute force in the last 48 hours"),
    "blocklist_de": ("blocklist.de", "Reported attackers in the last 48 hours"),
    "spamhaus_drop": ("Spamhaus DROP", "Hijacked or criminal netblocks"),
}
TOR_LISTS = frozenset({"tor_exits"})

_DOCUMENTATION = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #


def parse_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def scope_of(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Classify an address. Only ``public`` addresses are looked up further."""
    if address.is_loopback:
        return "loopback"
    if address.is_unspecified:
        return "reserved"
    if address.is_multicast:
        return "multicast"
    if address.is_link_local:
        return "link_local"
    if any(address in network for network in _DOCUMENTATION if network.version == address.version):
        return "documentation"
    if address.version == 4 and address in _CGNAT:
        return "cgnat"
    # Check reserved first: Python's is_private also covers 240.0.0.0/4.
    if address.is_reserved:
        return "reserved"
    if address.is_private:
        return "private"
    if not address.is_global:
        return "reserved"
    return "public"


# --------------------------------------------------------------------------- #
# Blocklists
# --------------------------------------------------------------------------- #


@dataclass
class Blocklist:
    id: str
    label: str
    description: str
    path: Path
    entries: int = 0
    updated: str | None = None
    # Per IP version: sorted, merged (start, end) integer ranges.
    _starts: dict[int, list[int]] = field(default_factory=dict)
    _ends: dict[int, list[int]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "Blocklist":
        stem = path.stem
        label, description = KNOWN_LISTS.get(stem, (stem.replace("_", " "), ""))
        ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        entries = 0
        if path.stat().st_size > MAX_LIST_BYTES:
            raise ValueError(f"{path.name} is larger than 64 MiB")
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                token = line.split("#", 1)[0].split(";", 1)[0].strip().split()
                if not token:
                    continue
                try:
                    network = ipaddress.ip_network(token[0], strict=False)
                except ValueError:
                    continue
                ranges[network.version].append(
                    (int(network.network_address), int(network.broadcast_address))
                )
                entries += 1
        blocklist = cls(
            id=stem,
            label=label,
            description=description,
            path=path,
            entries=entries,
            updated=datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds"),
        )
        for version, items in ranges.items():
            items.sort()
            merged: list[list[int]] = []
            for start, end in items:
                if merged and start <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            blocklist._starts[version] = [r[0] for r in merged]
            blocklist._ends[version] = [r[1] for r in merged]
        return blocklist

    def __contains__(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        starts = self._starts.get(address.version) or []
        value = int(address)
        index = bisect.bisect_right(starts, value) - 1
        return index >= 0 and self._ends[address.version][index] >= value


# --------------------------------------------------------------------------- #
# Store
# --------------------------------------------------------------------------- #


def _attribution(database_type: str) -> dict[str, str] | None:
    lowered = database_type.lower()
    if lowered.startswith("dbip") or "db-ip" in lowered:
        return {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}
    if lowered.startswith("geolite2") or lowered.startswith("geoip2"):
        return {
            "text": "This product includes GeoLite2 data created by MaxMind",
            "url": "https://www.maxmind.com",
        }
    return None


@dataclass
class _Database:
    path: Path
    reader: Any
    database_type: str
    build_date: str

    def summary(self) -> dict[str, Any]:
        return {
            "file": self.path.name,
            "type": self.database_type,
            "build_date": self.build_date,
            "attribution": _attribution(self.database_type),
        }


def _open_database(path: Path) -> _Database | None:
    try:
        import maxminddb

        reader = maxminddb.open_database(str(path))
        meta = reader.metadata()
        built = datetime.fromtimestamp(meta.build_epoch, timezone.utc).date().isoformat()
        return _Database(path=path, reader=reader, database_type=meta.database_type, build_date=built)
    except Exception as exc:  # corrupt/partial file must not break the API
        logger.warning("intel: cannot open %s: %s", path.name, exc)
        return None


@dataclass
class IntelStore:
    directory: Path
    enabled: bool = True
    geo: _Database | None = None
    asn: _Database | None = None
    lists: list[Blocklist] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    fingerprint: tuple = ()

    @property
    def has_data(self) -> bool:
        return bool(self.geo or self.asn or self.lists)

    def close(self) -> None:
        for database in (self.geo, self.asn):
            if database is not None:
                try:
                    database.reader.close()
                except Exception:  # pragma: no cover
                    pass

    def status(self) -> dict[str, Any]:
        attributions = [
            a for a in (
                _attribution(self.geo.database_type) if self.geo else None,
                _attribution(self.asn.database_type) if self.asn else None,
            ) if a
        ]
        unique = list({a["text"]: a for a in attributions}.values())
        return {
            "enabled": self.enabled,
            "directory": display_dir(self.directory),
            "geo": self.geo.summary() if self.geo else None,
            "asn": self.asn.summary() if self.asn else None,
            "lists": [
                {"id": b.id, "label": b.label, "description": b.description,
                 "entries": b.entries, "updated": b.updated}
                for b in self.lists
            ],
            "errors": self.errors,
            "attribution": unique,
        }


def intel_dir() -> Path:
    raw = os.environ.get("GREYWATCH_INTEL_DIR", "").strip()
    if raw:
        return Path(raw)
    from .siem import DEFAULT_DB_PATH

    db_path = Path(os.environ.get("GREYWATCH_DB", str(DEFAULT_DB_PATH)))
    return db_path.resolve().parent / "intel"


def intel_enabled() -> bool:
    return os.environ.get("GREYWATCH_INTEL_ENABLED", "1").strip().lower() not in (
        "0", "false", "no", "off",
    )


def display_dir(path: Path) -> str:
    repo = Path(__file__).resolve().parents[2]
    try:
        return str(Path(path).resolve().relative_to(repo))
    except ValueError:
        return str(path)


def _fingerprint(directory: Path) -> tuple:
    if not directory.is_dir():
        return ()
    items = []
    for path in sorted(directory.iterdir()):
        if path.suffix in (".mmdb", *LIST_SUFFIXES) and path.is_file():
            stat = path.stat()
            items.append((path.name, stat.st_size, stat.st_mtime_ns))
    return tuple(items)


def load_store(directory: Path, *, enabled: bool = True) -> IntelStore:
    store = IntelStore(directory=directory, enabled=enabled)
    if not enabled or not directory.is_dir():
        return store
    store.fingerprint = _fingerprint(directory)
    for name in GEO_FILES:
        if (directory / name).is_file():
            store.geo = _open_database(directory / name)
            if store.geo is None:
                store.errors.append(f"{name}: unreadable MaxMind database")
            break
    for name in ASN_FILES:
        if (directory / name).is_file():
            store.asn = _open_database(directory / name)
            if store.asn is None:
                store.errors.append(f"{name}: unreadable MaxMind database")
            break
    for path in sorted(directory.iterdir()):
        if path.suffix in LIST_SUFFIXES and path.is_file():
            try:
                store.lists.append(Blocklist.load(path))
            except (OSError, ValueError) as exc:
                store.errors.append(f"{path.name}: {exc}")
    return store


_lock = threading.RLock()
_store: IntelStore | None = None
_checked_at = 0.0
_generation = 0


def store() -> IntelStore:
    """Return the current store, reloading if files changed (checked each minute)."""
    global _store, _checked_at, _generation
    with _lock:
        now = time.monotonic()
        directory = intel_dir()
        enabled = intel_enabled()
        stale = (
            _store is None
            or _store.directory != directory
            or _store.enabled != enabled
            or (now - _checked_at >= RECHECK_SECONDS and _fingerprint(directory) != _store.fingerprint)
        )
        if stale:
            if _store is not None:
                _store.close()
            _store = load_store(directory, enabled=enabled)
            _generation += 1
            _lookup_cached.cache_clear()
            if _store.has_data:
                logger.info(
                    "intel: geo=%s asn=%s lists=%d",
                    _store.geo.path.name if _store.geo else None,
                    _store.asn.path.name if _store.asn else None,
                    len(_store.lists),
                )
        if stale or now - _checked_at >= RECHECK_SECONDS:
            _checked_at = now
        return _store


def reset() -> None:
    """Forget the loaded store (tests, and after scripts/intel_fetch.py)."""
    global _store, _checked_at
    with _lock:
        if _store is not None:
            _store.close()
        _store = None
        _checked_at = 0.0
        _lookup_cached.cache_clear()


# --------------------------------------------------------------------------- #
# Lookup
# --------------------------------------------------------------------------- #


def _name(record: Mapping[str, Any] | None, key: str) -> str | None:
    if not isinstance(record, Mapping):
        return None
    names = (record.get(key) or {}).get("names") if isinstance(record.get(key), Mapping) else None
    return names.get("en") if isinstance(names, Mapping) else None


@lru_cache(maxsize=8192)
def _lookup_cached(generation: int, text: str) -> dict[str, Any] | None:
    address = parse_ip(text)
    if address is None:
        return None
    current = _store
    result: dict[str, Any] = {
        "ip": str(address),
        "scope": scope_of(address),
        "country_code": None,
        "country": None,
        "continent": None,
        "city": None,
        "asn": None,
        "as_org": None,
        "lists": [],
        "tor": False,
        "listed": False,
    }
    if result["scope"] != "public" or current is None or not current.enabled:
        return result
    if current.geo is not None:
        try:
            record = current.geo.reader.get(str(address))
        except Exception:  # pragma: no cover - reader errors must not escape
            record = None
        if isinstance(record, Mapping):
            country = record.get("country") or record.get("registered_country") or {}
            result["country_code"] = country.get("iso_code") if isinstance(country, Mapping) else None
            result["country"] = _name(record, "country") or _name(record, "registered_country")
            result["continent"] = _name(record, "continent")
            result["city"] = _name(record, "city")
    if current.asn is not None:
        try:
            record = current.asn.reader.get(str(address))
        except Exception:  # pragma: no cover
            record = None
        if isinstance(record, Mapping):
            result["asn"] = record.get("autonomous_system_number")
            result["as_org"] = record.get("autonomous_system_organization")
    hits = [b for b in current.lists if address in b]
    result["lists"] = [{"id": b.id, "label": b.label} for b in hits]
    result["tor"] = any(b.id in TOR_LISTS for b in hits)
    result["listed"] = any(b.id not in TOR_LISTS for b in hits)
    return result


def lookup(ip: Any) -> dict[str, Any] | None:
    """Enrich one IP. ``None`` for empty/invalid values (e.g. the ``-`` sentinel)."""
    if parse_ip(ip) is None:
        return None
    store()
    result = _lookup_cached(_generation, str(ip).strip())
    return None if result is None else {**result, "lists": list(result["lists"])}


def compact(ip: Any) -> dict[str, Any] | None:
    """The subset embedded in alert, incident and webhook payloads."""
    full = lookup(ip)
    if full is None:
        return None
    return {
        key: full[key]
        for key in ("scope", "country_code", "country", "city", "asn", "as_org", "lists", "tor", "listed")
    }


def history(connection: sqlite3.Connection, ip: str) -> dict[str, Any]:
    """What this Greywatch instance has seen from ``ip``."""
    events = connection.execute(
        "SELECT COUNT(*) AS total, MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen "
        "FROM events WHERE source_ip = ?",
        (ip,),
    ).fetchone()
    by_type = connection.execute(
        "SELECT event_type, COUNT(*) AS total FROM events WHERE source_ip = ? "
        "GROUP BY event_type ORDER BY total DESC LIMIT 8",
        (ip,),
    ).fetchall()
    alerts = connection.execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open "
        "FROM alerts WHERE source_ip = ?",
        (ip,),
    ).fetchone()
    users = connection.execute(
        "SELECT COUNT(DISTINCT username) FROM events WHERE source_ip = ? AND username IS NOT NULL",
        (ip,),
    ).fetchone()[0]
    return {
        "events": events[0] or 0,
        "first_seen": events[1],
        "last_seen": events[2],
        "event_types": {row[0]: row[1] for row in by_type},
        "distinct_usernames": users or 0,
        "alerts": alerts[0] or 0,
        "open_alerts": alerts[1] or 0,
    }
