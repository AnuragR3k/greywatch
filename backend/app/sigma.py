"""Sigma rule support: load community and custom Sigma rules as detections.

`Sigma <https://sigmahq.io>`_ is the open, vendor-neutral format most detection
content is published in. This module compiles Sigma YAML into Greywatch
detections at runtime -- no external converter, no query backend -- and runs
them in the same ingest transaction as the built-in rules.

How it fits together
--------------------
* **Loading.** ``*.yml``/``*.yaml`` files under ``GREYWATCH_SIGMA_RULES_DIR``
  (default ``rules/sigma``) are parsed with ``yaml.safe_load``, validated and
  compiled. Every file ends up either *loaded* or *skipped with a reason*;
  nothing is silently ignored. ``GET /api/v1/rules`` and
  ``python -m backend.app.sigma validate`` both report this.
* **Registry.** Each loaded rule is registered with :mod:`backend.app.rules`
  as ``SIGMA_<FILE_NAME>``, so alerts, notifications routing, retention and
  the dashboard treat it like any built-in rule.
* **Evidence.** A Sigma condition cannot be turned back into one SQL window,
  so a Sigma alert links the exact events that matched in ``alert_evidence``
  (migration v6). Alert detail and retention read that link.
* **Thresholds.** The aggregation form ``| count([field]) [by group] <op> N``
  with ``timeframe`` is supported. Matches are logged in ``sigma_matches`` so
  the count spans ingest batches; the window is measured in *event* time.
* **Raw logs.** Most SigmaHQ Linux rules are keyword searches over raw syslog
  text, which Greywatch's parsers would otherwise discard. Lines no parser
  recognizes are checked against the loaded rules; only lines that match are
  stored, as ``linux_log`` events, so the event store does not fill up with
  noise.

Supported Sigma
---------------
* ``logsource``: ``product: linux`` (``service`` ``sshd``, ``sudo``, ``auth``,
  ``syslog``, or any program name such as ``cron``); ``product: suricata``;
  ``category`` ``ids`` / ``firewall`` / ``dns`` / ``proxy`` / ``webserver``
  (answered from Suricata). Process, file, registry and auditd telemetry is
  not collected, so those rules are skipped with that reason.
* Detection: maps, lists of maps, keyword lists, ``null`` values, and the
  modifiers ``contains``, ``startswith``, ``endswith``, ``all``, ``re`` (with
  ``i``/``m``/``s``), ``cidr``, ``gt``/``gte``/``lt``/``lte``, ``exists`` and
  ``cased``. String matching is case-insensitive with ``*``/``?`` wildcards,
  as the Sigma specification requires.
* Conditions: ``and``/``or``/``not``, parentheses, ``1 of``/``any of``/
  ``all of`` with wildcards and ``them``, lists of conditions.
* Fields: Greywatch event fields plus common aliases (``User``, ``SourceIp``,
  ``DestinationPort`` ...), and any dotted path into Suricata's EVE JSON for
  network rules (``dns.rrname``, ``tls.sni``, ``http.hostname`` ...).

Anything else (correlation documents, ``near``, ``base64`` modifiers, unknown
fields) makes the rule *skipped*, never half-applied.
"""

from __future__ import annotations

import argparse
import contextvars
import fnmatch
import ipaddress
import json
import logging
import os
import re
import sqlite3
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import rules

logger = logging.getLogger("greywatch.sigma")

RULE_PREFIX = rules.SIGMA_RULE_PREFIX
DEFAULT_RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "sigma"
MAX_RULE_FILE_BYTES = 256 * 1024
MAX_RULES = 2000
MAX_TIMEFRAME = timedelta(days=7)
DEFAULT_TIMEFRAME = timedelta(minutes=5)
GENERIC_EVENT_TYPE = "linux_log"
#: Longest text a rule pattern is run against. Log lines are attacker
#: controlled; capping them bounds the cost of wildcard/regex backtracking.
MAX_MATCH_CHARS = 16 * 1024

LEVEL_TO_SEVERITY = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


class SigmaError(ValueError):
    """The rule is invalid or uses something Greywatch cannot evaluate."""


# --------------------------------------------------------------------------- #
# Event view: field resolution
# --------------------------------------------------------------------------- #

#: Greywatch's own event fields (plus the derived ``program``).
EVENT_FIELDS = frozenset(
    {
        "timestamp", "host", "event_type", "username", "source_ip", "dest_ip",
        "src_port", "dest_port", "proto", "signature", "signature_id",
        "category", "severity", "raw_message", "source", "program",
    }
)

#: Common Sigma / ECS / Windows-style names -> Greywatch fields (lowercase keys).
FIELD_ALIASES = {
    "user": "username", "user.name": "username", "targetusername": "username",
    "targetuser": "username", "accountname": "username", "subjectusername": "username",
    "sourceip": "source_ip", "src_ip": "source_ip", "source.ip": "source_ip",
    "clientip": "source_ip", "ipaddress": "source_ip", "src": "source_ip",
    "c-ip": "source_ip",
    "destinationip": "dest_ip", "dst_ip": "dest_ip", "destination.ip": "dest_ip",
    "dst": "dest_ip", "s-ip": "dest_ip",
    "sourceport": "src_port", "source.port": "src_port",
    "destinationport": "dest_port", "dst_port": "dest_port",
    "destination.port": "dest_port",
    "protocol": "proto", "network.transport": "proto",
    "hostname": "host", "computername": "host", "computer": "host",
    "host.name": "host",
    "message": "raw_message", "msg": "raw_message", "raw": "raw_message",
    "_raw": "raw_message",
    "eventtype": "event_type", "event.action": "event_type",
    "alert.signature": "signature", "alert.signature_id": "signature_id",
    "sid": "signature_id", "alert.category": "category",
    "process": "program", "processname": "program", "appname": "program",
    "syslog_identifier": "program", "syslogidentifier": "program",
    "process.name": "program",
}

#: Sigma network-category field names -> Suricata EVE JSON paths. A value of
#: ``("url", part)`` derives that part of ``http.url`` (stem/query/extension).
EVE_ALIASES: dict[str, Any] = {
    # dns
    "query": ("dns.rrname", "dns.query.rrname", "dns.queries.rrname"),
    "answer": ("dns.answers.rdata", "dns.rdata"),
    "record_type": ("dns.rrtype", "dns.queries.rrtype"),
    # proxy / webserver (W3C-style names used by SigmaHQ)
    "c-uri": ("http.url",),
    "cs-uri": ("http.url",),
    "c-uri-stem": ("url", "stem"),
    "cs-uri-stem": ("url", "stem"),
    "c-uri-query": ("url", "query"),
    "cs-uri-query": ("url", "query"),
    "c-uri-extension": ("url", "extension"),
    "cs-host": ("http.hostname",),
    "r-dns": ("http.hostname",),
    "c-useragent": ("http.http_user_agent",),
    "cs-user-agent": ("http.http_user_agent",),
    "cs-method": ("http.http_method",),
    "sc-status": ("http.status",),
    "cs-referrer": ("http.http_refer",),
    "cs-referer": ("http.http_refer",),
    "cs-content-type": ("http.http_content_type",),
    "c-ip": ("src_ip",),
    "dst-ip": ("dest_ip",),
    # tls
    "sni": ("tls.sni",),
    "ja3": ("tls.ja3.hash",),
    "ja3s": ("tls.ja3s.hash",),
}

#: Top-level EVE keys a network rule may reference without a dotted path.
EVE_TOP_LEVEL = frozenset(
    {"src_ip", "dest_ip", "src_port", "dest_port", "proto", "app_proto",
     "event_type", "in_iface", "flow_id", "community_id", "vlan", "direction"}
)
#: EVE objects whose nested fields a dotted path may address.
EVE_OBJECTS = frozenset(
    {"alert", "dns", "http", "tls", "flow", "ssh", "smtp", "ftp", "fileinfo",
     "anomaly", "dhcp", "krb5", "smb", "rdp", "snmp", "sip", "quic", "ike",
     "mqtt", "http2", "tftp", "nfs", "ja3", "ja4"}
)

#: Source-IP enrichment fields (backend.app.intel), usable on any event that
#: has a source IP. Rules using them are flagged ``requires_intel``.
INTEL_FIELDS = {
    "source_country": "country_code",
    "source_country_code": "country_code",
    "source_country_name": "country",
    "source_asn": "asn",
    "source_as_org": "as_org",
    "source_lists": "lists",
    "source_tor": "tor",
    "source_listed": "listed",
    "source_scope": "scope",
}

#: Field kinds seen while compiling the current rule.
_compile_kinds: contextvars.ContextVar[set | None] = contextvars.ContextVar("_compile_kinds", default=None)

_FIELD_PATH = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*$")
_SYSLOG_TAG = re.compile(
    r"(?:^|\s)(?P<program>[A-Za-z0-9_.\-/()]+?)(?:\[\d+\])?:\s"
)
_EVENT_TYPE_PROGRAM = {
    "ssh_login_failed": "sshd",
    "ssh_invalid_user": "sshd",
    "ssh_login_success": "sshd",
    "sudo_command": "sudo",
    "sudo_session_opened": "sudo",
    "sudo_session_closed": "sudo",
    "user_created": "useradd",
}


def _cap(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_MATCH_CHARS:
        return value[:MAX_MATCH_CHARS]
    return value


def canonical_field(name: str, *, network: bool) -> tuple[str, Any]:
    """Resolve a Sigma field name to ``("event", field)`` or ``("eve", paths)``.

    Raises :class:`SigmaError` for fields Greywatch events never carry.
    """
    lowered = name.lower()
    if lowered in INTEL_FIELDS:
        kinds = _compile_kinds.get()
        if kinds is not None:
            kinds.add("intel")
        return "intel", INTEL_FIELDS[lowered]
    if lowered in EVENT_FIELDS:
        return "event", lowered
    if lowered in FIELD_ALIASES:
        return "event", FIELD_ALIASES[lowered]
    if network:
        if lowered in EVE_ALIASES:
            target = EVE_ALIASES[lowered]
            if target[0] == "url":
                return "url", target[1]
            return "eve", target
        if lowered in EVE_TOP_LEVEL:
            return "eve", (lowered,)
        if _FIELD_PATH.match(name) and "." in name and name.split(".", 1)[0].lower() in EVE_OBJECTS:
            return "eve", (name,)
    raise SigmaError(f"field '{name}' is not available in Greywatch events")


class EventView:
    """Read-only, lazily computed field access over one normalized event."""

    __slots__ = ("event", "_eve", "_program", "_intel")

    _UNSET = object()

    def __init__(self, event: Mapping[str, Any]) -> None:
        self.event = event
        self._eve: Any = EventView._UNSET
        self._program: Any = EventView._UNSET
        self._intel: Any = EventView._UNSET

    @property
    def event_type(self) -> str:
        return str(self.event.get("event_type") or "")

    @property
    def is_network(self) -> bool:
        return self.event_type.startswith("suricata_")

    @property
    def program(self) -> str | None:
        if self._program is EventView._UNSET:
            program = _EVENT_TYPE_PROGRAM.get(self.event_type)
            if program is None and not self.is_network:
                raw = str(self.event.get("raw_message") or "")
                match = _SYSLOG_TAG.search(raw[:256])
                if match:
                    program = match.group("program").rsplit("/", 1)[-1].lower()
            if program is None and self.event_type == "pam_auth_failed":
                raw = str(self.event.get("raw_message") or "").lower()
                program = "sudo" if "sudo" in raw else None
            self._program = program
        return self._program

    def eve(self) -> Any:
        if self._eve is EventView._UNSET:
            parsed = None
            if self.is_network:
                try:
                    parsed = json.loads(self.event.get("raw_message") or "")
                except (TypeError, ValueError):
                    parsed = None
            self._eve = parsed if isinstance(parsed, dict) else None
        return self._eve

    def intel(self) -> dict | None:
        if self._intel is EventView._UNSET:
            from . import intel

            try:
                self._intel = intel.compact(self.event.get("source_ip"))
            except Exception:  # enrichment must never break matching
                logger.exception("intel lookup failed during Sigma evaluation")
                self._intel = None
        return self._intel

    def values(self, resolved: tuple[str, Any]) -> list[Any]:
        """Return every value the field has on this event (possibly empty)."""
        kind, target = resolved
        if kind == "intel":
            info = self.intel()
            value = None if info is None else info.get(target)
            if target == "lists":
                return [item["id"] for item in (value or [])]
            return [] if value is None or value == "" else [value]
        if kind == "event":
            value = self.program if target == "program" else self.event.get(target)
            return [] if value is None or value == "" else [_cap(value)]
        document = self.eve()
        if document is None:
            return []
        if kind == "url":
            return [_cap(v) for v in _url_part(document, target)]
        found: list[Any] = []
        for path in target:
            _walk(document, path.split("."), found)
        return [_cap(v) for v in found]


def _url_part(document: Mapping[str, Any], part: str) -> list[Any]:
    http = document.get("http")
    url = http.get("url") if isinstance(http, Mapping) else None
    if not isinstance(url, str) or not url:
        return []
    stem, sep, query = url.partition("?")
    if part == "stem":
        return [stem]
    if part == "query":
        return [sep + query] if sep else []
    name = stem.rsplit("/", 1)[-1]
    return [name.rsplit(".", 1)[-1]] if "." in name else []


def _walk(node: Any, parts: list[str], out: list[Any]) -> None:
    if not parts:
        if isinstance(node, list):
            out.extend(item for item in node if item is not None and not isinstance(item, (dict, list)))
        elif node is not None and not isinstance(node, dict):
            out.append(node)
        return
    if isinstance(node, list):
        for item in node:
            _walk(item, parts, out)
    elif isinstance(node, dict):
        if parts[0] in node:
            _walk(node[parts[0]], parts[1:], out)


# --------------------------------------------------------------------------- #
# Logsource
# --------------------------------------------------------------------------- #

_AUTH_EVENT_TYPES = frozenset(
    {
        "ssh_login_failed", "ssh_invalid_user", "ssh_login_success",
        "pam_auth_failed", "sudo_command", "sudo_session_opened",
        "sudo_session_closed", "user_created",
    }
)
_AUTH_PROGRAMS = frozenset(
    {
        "sshd", "sudo", "su", "login", "useradd", "adduser", "usermod",
        "userdel", "groupadd", "groupmod", "passwd", "chpasswd", "chage",
        "gpasswd", "systemd-logind", "polkitd", "pkexec", "unix_chkpwd",
        "gdm-password", "sshd-session",
    }
)
_SERVICE_EVENT_TYPES = {
    "sshd": frozenset({"ssh_login_failed", "ssh_invalid_user", "ssh_login_success"}),
    "sudo": frozenset({"sudo_command", "sudo_session_opened", "sudo_session_closed"}),
    "auth": _AUTH_EVENT_TYPES,
}
_SERVICE_PROGRAMS = {
    "sshd": frozenset({"sshd", "sshd-session"}),
    "sudo": frozenset({"sudo"}),
    "auth": _AUTH_PROGRAMS,
    "cron": frozenset({"cron", "crond", "anacron"}),
    "clamav": frozenset({"clamd", "freshclam", "clamav", "clamscan"}),
    "guacamole": frozenset({"guacd", "guacamole"}),
}
_NETWORK_CATEGORIES = {
    "ids": frozenset({"suricata_alert"}),
    "firewall": frozenset({"suricata_flow"}),
    "network_traffic": frozenset({"suricata_flow"}),
    "dns": frozenset({"suricata_dns"}),
    "proxy": frozenset({"suricata_http"}),
    "webserver": frozenset({"suricata_http"}),
}
_SURICATA_TYPES = frozenset(
    {"suricata_alert", "suricata_flow", "suricata_dns", "suricata_http", "suricata_tls"}
)
_UNCOLLECTED_SERVICES = {
    "auditd": "auditd records are not collected",
    "sysmon": "Sysmon for Linux is not collected",
}


@dataclass(frozen=True)
class Logsource:
    """Which Greywatch events a rule may see."""

    network: bool
    event_types: frozenset[str] | None = None
    programs: frozenset[str] | None = None
    accepts_unparsed: bool = False
    label: str = ""

    def applies(self, view: EventView) -> bool:
        if self.network:
            return view.event_type in (self.event_types or _SURICATA_TYPES)
        if view.is_network:
            return False
        if self.event_types is None and self.programs is None:
            return True
        if self.event_types is not None and view.event_type in self.event_types:
            return True
        if self.programs is not None and view.program in self.programs:
            return True
        return False


def compile_logsource(raw: Any) -> Logsource:
    if not isinstance(raw, Mapping):
        raise SigmaError("logsource must be a mapping")
    product = str(raw.get("product") or "").lower() or None
    service = str(raw.get("service") or "").lower() or None
    category = str(raw.get("category") or "").lower() or None
    label = "/".join(part for part in (product, category, service) if part)

    if product in ("suricata",) or (product is None and category in _NETWORK_CATEGORIES):
        if service:
            raise SigmaError(f"logsource service '{service}' is not available for network rules")
        if category and category not in _NETWORK_CATEGORIES:
            raise SigmaError(f"logsource category '{category}' is not collected by Greywatch")
        types = _NETWORK_CATEGORIES.get(category) if category else _SURICATA_TYPES
        return Logsource(network=True, event_types=types, label=label)

    if product not in (None, "linux", "unix"):
        raise SigmaError(f"logsource product '{product}' is not collected by Greywatch")
    if category:
        raise SigmaError(
            f"logsource category '{category}' needs telemetry Greywatch does not collect"
        )
    if service in _UNCOLLECTED_SERVICES:
        raise SigmaError(f"logsource service '{service}': {_UNCOLLECTED_SERVICES[service]}")
    if product is None and service is None:
        raise SigmaError("logsource must name a product, service or category")

    if service is None or service == "syslog":
        return Logsource(network=False, accepts_unparsed=True, label=label)
    event_types = _SERVICE_EVENT_TYPES.get(service, frozenset())
    programs = _SERVICE_PROGRAMS.get(service, frozenset({service}))
    return Logsource(
        network=False,
        event_types=event_types,
        programs=programs,
        accepts_unparsed=True,
        label=label,
    )


# --------------------------------------------------------------------------- #
# Value matching
# --------------------------------------------------------------------------- #

Predicate = Callable[[EventView], bool]

_SUPPORTED_MODIFIERS = frozenset(
    {"contains", "startswith", "endswith", "all", "re", "cidr", "gt", "gte",
     "lt", "lte", "exists", "cased", "i", "m", "s"}
)


class _Wildcard:
    """A Sigma string pattern (``*``/``?`` wildcards, backslash escapes).

    Patterns with only ``*`` are matched with sequential substring searches,
    which is linear in the text length and cannot backtrack on attacker-chosen
    log lines. Patterns using ``?`` fall back to a compiled regex.
    """

    __slots__ = ("anchor_start", "anchor_end", "cased", "segments", "regex")

    _STAR = object()
    _ONE = object()

    def __init__(self, value: str, *, anchor_start: bool, anchor_end: bool, cased: bool) -> None:
        self.anchor_start = anchor_start
        self.anchor_end = anchor_end
        self.cased = cased
        tokens: list[Any] = []
        i = 0
        while i < len(value):
            ch = value[i]
            if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
                tokens.append(value[i + 1])
                i += 2
                continue
            tokens.append(_Wildcard._STAR if ch == "*" else _Wildcard._ONE if ch == "?" else ch)
            i += 1
        self.regex: re.Pattern | None = None
        self.segments: list[str] = []
        if any(t is _Wildcard._ONE for t in tokens):
            pattern = "".join(
                ".*" if t is _Wildcard._STAR else "." if t is _Wildcard._ONE else re.escape(t)
                for t in tokens
            )
            if anchor_start:
                pattern = "^" + pattern
            if anchor_end:
                pattern += "$"
            self.regex = re.compile(pattern, re.DOTALL | (0 if cased else re.IGNORECASE))
            return
        segment: list[str] = []
        for token in tokens:
            if token is _Wildcard._STAR:
                self.segments.append("".join(segment))
                segment = []
            else:
                segment.append(token)
        self.segments.append("".join(segment))
        if not cased:
            self.segments = [part.lower() for part in self.segments]

    def __call__(self, text: str) -> bool:
        if self.regex is not None:
            return self.regex.search(text) is not None
        if not self.cased:
            text = text.lower()
        parts = self.segments
        if len(parts) == 1:
            only = parts[0]
            if self.anchor_start and self.anchor_end:
                return text == only
            if self.anchor_start:
                return text.startswith(only)
            if self.anchor_end:
                return text.endswith(only)
            return only in text
        # parts[0] is before the first '*', parts[-1] after the last one.
        position, limit = 0, len(text)
        first, last, middle = parts[0], parts[-1], parts[1:-1]
        if self.anchor_start:
            if not text.startswith(first):
                return False
            position = len(first)
        elif first:
            middle = [first, *middle]
        if self.anchor_end:
            if not text.endswith(last):
                return False
            limit = len(text) - len(last)
            if limit < position:
                return False
        elif last:
            middle = [*middle, last]
        for part in middle:
            if not part:
                continue
            found = text.find(part, position, limit)
            if found < 0:
                return False
            position = found + len(part)
        return True


def _wildcard(value: str, *, anchor_start: bool, anchor_end: bool, cased: bool) -> _Wildcard:
    return _Wildcard(value, anchor_start=anchor_start, anchor_end=anchor_end, cased=cased)


def _to_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _value_test(value: Any, modifiers: list[str]) -> Callable[[Any], bool]:
    """Return a test for ONE expected value against ONE actual field value."""
    mods = set(modifiers)
    cased = "cased" in mods

    if "re" in mods:
        if not isinstance(value, str):
            raise SigmaError("the 're' modifier needs a string pattern")
        flags = 0
        flags |= re.IGNORECASE if "i" in mods else 0
        flags |= re.MULTILINE if "m" in mods else 0
        flags |= re.DOTALL if "s" in mods else 0
        try:
            compiled = re.compile(value, flags)
        except re.error as exc:
            raise SigmaError(f"invalid regular expression {value!r}: {exc}") from exc
        return lambda actual: compiled.search(str(actual)) is not None

    if "cidr" in mods:
        try:
            network = ipaddress.ip_network(str(value), strict=False)
        except ValueError as exc:
            raise SigmaError(f"invalid CIDR {value!r}") from exc

        def _cidr(actual: Any) -> bool:
            try:
                return ipaddress.ip_address(str(actual).split("%", 1)[0]) in network
            except ValueError:
                return False

        return _cidr

    for op in ("gt", "gte", "lt", "lte"):
        if op in mods:
            bound = _to_number(value)
            if bound is None:
                raise SigmaError(f"the '{op}' modifier needs a number")
            compare = {
                "gt": lambda a: a > bound, "gte": lambda a: a >= bound,
                "lt": lambda a: a < bound, "lte": lambda a: a <= bound,
            }[op]
            return lambda actual: (n := _to_number(actual)) is not None and compare(n)

    if isinstance(value, bool):
        return lambda actual: str(actual).lower() == str(value).lower()

    if isinstance(value, (int, float)):
        target = float(value)
        text = str(value)
        return lambda actual: (
            (n := _to_number(actual)) is not None and n == target
        ) or str(actual) == text

    if not isinstance(value, str):
        raise SigmaError(f"unsupported value {value!r}")

    contains = "contains" in mods
    starts = "startswith" in mods
    ends = "endswith" in mods
    matcher = _wildcard(
        value,
        anchor_start=not contains and not ends,
        anchor_end=not contains and not starts,
        cased=cased,
    )
    return lambda actual: matcher(str(actual))


def _compile_field_item(key: str, value: Any, *, network: bool) -> Predicate:
    parts = key.split("|")
    field_name, modifiers = parts[0], [m.lower() for m in parts[1:] if m]
    unknown = [m for m in modifiers if m not in _SUPPORTED_MODIFIERS]
    if unknown:
        raise SigmaError(f"modifier '{unknown[0]}' is not supported")
    if any(m in ("i", "m", "s") for m in modifiers) and "re" not in modifiers:
        raise SigmaError("regex flags need the 're' modifier")
    match_all = "all" in modifiers
    values = value if isinstance(value, list) else [value]
    if not values:
        raise SigmaError(f"field '{field_name}' has an empty value list")

    if field_name == "":
        # Keyword-style map entry ``'|all': [...]`` searches the raw message.
        resolved = ("event", "raw_message")
        modifiers = [m for m in modifiers if m != "all"] or ["contains"]
        if "contains" not in modifiers and not ({"startswith", "endswith", "re"} & set(modifiers)):
            modifiers.append("contains")
    else:
        resolved = canonical_field(field_name, network=network)

    if "exists" in modifiers:
        if len(values) != 1 or not isinstance(values[0], bool):
            raise SigmaError("the 'exists' modifier needs true or false")
        expected = values[0]
        return lambda view: bool(view.values(resolved)) == expected

    if any(v is None for v in values):
        if len(values) != 1:
            raise SigmaError("null cannot be combined with other values")
        return lambda view: not view.values(resolved)

    tests = [_value_test(v, modifiers) for v in values]

    def _predicate(view: EventView) -> bool:
        actuals = view.values(resolved)
        if not actuals:
            return False
        if match_all:
            return all(any(test(a) for a in actuals) for test in tests)
        return any(test(a) for a in actuals for test in tests)

    return _predicate


def _compile_map(node: Mapping[str, Any], *, network: bool) -> Predicate:
    if not node:
        raise SigmaError("empty detection map")
    items = [_compile_field_item(str(k), v, network=network) for k, v in node.items()]
    return lambda view: all(item(view) for item in items)


def _compile_keywords(values: list[Any]) -> Predicate:
    tests = []
    for value in values:
        if isinstance(value, (dict, list)) or value is None:
            raise SigmaError("keyword lists may only contain strings or numbers")
        tests.append(_wildcard(str(value), anchor_start=False, anchor_end=False, cased=False))

    def _keywords(view: EventView) -> bool:
        text = _cap(str(view.event.get("raw_message") or ""))
        return any(test(text) for test in tests)

    return _keywords


def compile_search(name: str, node: Any, *, network: bool) -> Predicate:
    """Compile one named search identifier from ``detection``."""
    try:
        if isinstance(node, Mapping):
            return _compile_map(node, network=network)
        if isinstance(node, list):
            if not node:
                raise SigmaError("empty list")
            if all(isinstance(item, Mapping) for item in node):
                alternatives = [_compile_map(item, network=network) for item in node]
                return lambda view: any(alt(view) for alt in alternatives)
            if all(not isinstance(item, (Mapping, list)) for item in node):
                return _compile_keywords(node)
            raise SigmaError("mixes maps and keywords")
        if isinstance(node, (str, int, float)):
            return _compile_keywords([node])
    except SigmaError as exc:
        raise SigmaError(f"search '{name}': {exc}") from exc
    raise SigmaError(f"search '{name}' has an unsupported shape")


# --------------------------------------------------------------------------- #
# Condition parsing
# --------------------------------------------------------------------------- #

_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


@dataclass(frozen=True)
class Aggregation:
    function: str
    field: str | None
    group_by: str | None
    op: str
    value: float

    def satisfied(self, count: float) -> bool:
        return {
            ">": count > self.value, ">=": count >= self.value,
            "<": count < self.value, "<=": count <= self.value,
            "==": count == self.value, "=": count == self.value,
        }[self.op]

    def describe(self) -> str:
        inner = self.field or ""
        by = f" by {self.group_by}" if self.group_by else ""
        value = int(self.value) if self.value == int(self.value) else self.value
        return f"count({inner}){by} {self.op} {value}"


_AGGREGATION = re.compile(
    r"^\s*(?P<fn>\w+)\(\s*(?P<field>[^)\s]*)\s*\)\s*"
    r"(?:by\s+(?P<group>[^\s<>=]+)\s*)?(?P<op>>=|<=|==|=|>|<)\s*(?P<value>\d+(?:\.\d+)?)\s*$",
    re.IGNORECASE,
)


def _parse_aggregation(text: str) -> Aggregation:
    match = _AGGREGATION.match(text)
    if not match:
        if re.match(r"^\s*near\b", text, re.IGNORECASE):
            raise SigmaError("the 'near' aggregation is not supported")
        raise SigmaError(f"unsupported aggregation '{text.strip()}'")
    if match.group("fn").lower() != "count":
        raise SigmaError(f"aggregation '{match.group('fn')}' is not supported (only count)")
    return Aggregation(
        function="count",
        field=match.group("field") or None,
        group_by=match.group("group"),
        op=match.group("op"),
        value=float(match.group("value")),
    )


class _ConditionParser:
    def __init__(self, text: str, searches: Mapping[str, Predicate]) -> None:
        self.tokens = _TOKEN.findall(text)
        self.pos = 0
        self.searches = searches

    def parse(self) -> Predicate:
        if not self.tokens:
            raise SigmaError("empty condition")
        node = self._or()
        if self.pos != len(self.tokens):
            raise SigmaError(f"unexpected '{self.tokens[self.pos]}' in condition")
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def _or(self) -> Predicate:
        terms = [self._and()]
        while self._peek() == "or":
            self._take()
            terms.append(self._and())
        return terms[0] if len(terms) == 1 else (lambda v, t=terms: any(x(v) for x in t))

    def _and(self) -> Predicate:
        terms = [self._not()]
        while self._peek() == "and":
            self._take()
            terms.append(self._not())
        return terms[0] if len(terms) == 1 else (lambda v, t=terms: all(x(v) for x in t))

    def _not(self) -> Predicate:
        if self._peek() == "not":
            self._take()
            inner = self._not()
            return lambda v: not inner(v)
        return self._primary()

    def _primary(self) -> Predicate:
        token = self._peek()
        if token is None:
            raise SigmaError("condition ends unexpectedly")
        if token == "(":
            self._take()
            node = self._or()
            if self._peek() != ")":
                raise SigmaError("missing ')' in condition")
            self._take()
            return node
        if token in ("all", "any") or token.isdigit():
            if self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].lower() == "of":
                return self._quantifier()
        if token in ("and", "or", ")", "of"):
            raise SigmaError(f"unexpected '{token}' in condition")
        name = self._take()
        if name not in self.searches:
            raise SigmaError(f"condition references unknown search '{name}'")
        return self.searches[name]

    def _quantifier(self) -> Predicate:
        quantity = self._take().lower()
        self._take()  # "of"
        if self._peek() is None:
            raise SigmaError("'of' needs a search name or 'them'")
        pattern = self._take()
        if pattern.lower() == "them":
            names = [n for n in self.searches if not n.startswith("_")]
        else:
            names = [n for n in self.searches if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise SigmaError(f"'{pattern}' matches no search in the condition")
        selected = [self.searches[n] for n in names]
        if quantity == "all":
            return lambda v: all(s(v) for s in selected)
        needed = 1 if quantity == "any" else int(quantity)
        if needed < 1:
            raise SigmaError("'0 of' is not a valid quantifier")
        return lambda v: sum(1 for s in selected if s(v)) >= needed


def compile_condition(
    condition: Any, searches: Mapping[str, Predicate]
) -> tuple[Predicate, Aggregation | None]:
    conditions = condition if isinstance(condition, list) else [condition]
    if not conditions or not all(isinstance(c, str) for c in conditions):
        raise SigmaError("condition must be a string or a list of strings")
    predicates: list[Predicate] = []
    aggregation: Aggregation | None = None
    for text in conditions:
        expression, _, aggregate = text.partition("|")
        if aggregate:
            if len(conditions) > 1:
                raise SigmaError("aggregations cannot be combined with a condition list")
            aggregation = _parse_aggregation(aggregate)
        predicates.append(_ConditionParser(expression, searches).parse())
    if len(predicates) == 1:
        return predicates[0], aggregation
    return (lambda v: any(p(v) for p in predicates)), aggregation


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #

_TIMEFRAME = re.compile(r"^\s*(\d+)\s*([smhdM])\s*$")


def parse_timeframe(raw: Any) -> timedelta:
    match = _TIMEFRAME.match(str(raw))
    if not match:
        raise SigmaError(f"invalid timeframe '{raw}' (use e.g. 30s, 5m, 1h, 1d)")
    amount, unit = int(match.group(1)), match.group(2)
    if unit == "M":
        unit = "d"
        amount *= 30
    delta = {"s": timedelta(seconds=amount), "m": timedelta(minutes=amount),
             "h": timedelta(hours=amount), "d": timedelta(days=amount)}[unit]
    if delta <= timedelta(0) or delta > MAX_TIMEFRAME:
        raise SigmaError("timeframe must be between 1 second and 7 days")
    return delta


def _attack_ids(tags: Iterable[Any]) -> tuple[str, ...]:
    ids = []
    for tag in tags:
        text = str(tag).lower()
        match = re.match(r"^attack\.(t\d{4}(?:\.\d{3})?)$", text)
        if match:
            ids.append(match.group(1).upper())
    return tuple(dict.fromkeys(ids))


MAX_RULE_ID_LENGTH = 64


def rule_id_for(path: Path) -> str:
    """``SIGMA_<FILE_STEM>``; long names keep a hash suffix so ids stay unique."""
    stem = re.sub(r"[^A-Za-z0-9]+", "_", path.stem).strip("_").upper() or "RULE"
    rule_id = f"{RULE_PREFIX}{stem}"
    if len(rule_id) <= MAX_RULE_ID_LENGTH:
        return rule_id
    import hashlib

    digest = hashlib.sha256(stem.encode("utf-8")).hexdigest()[:6].upper()
    keep = MAX_RULE_ID_LENGTH - len(RULE_PREFIX) - len(digest) - 1
    return f"{RULE_PREFIX}{stem[:keep].rstrip('_')}_{digest}"


@dataclass
class SigmaRule:
    rule_id: str
    sigma_id: str | None
    title: str
    description: str
    level: str
    severity: str
    status: str | None
    attack_ids: tuple[str, ...]
    tags: tuple[str, ...]
    references: tuple[str, ...]
    author: str | None
    falsepositives: tuple[str, ...]
    path: Path
    logsource: Logsource
    matcher: Predicate
    aggregation: Aggregation | None
    timeframe: timedelta | None
    group_resolved: tuple[str, Any] | None = None
    field_resolved: tuple[str, Any] | None = None
    requires_intel: bool = False

    def matches(self, view: EventView) -> bool:
        return self.logsource.applies(view) and self.matcher(view)

    def summary(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "sigma_id": self.sigma_id,
            "title": self.title,
            "description": self.description,
            "level": self.level,
            "severity": self.severity,
            "status": self.status,
            "attack_ids": list(self.attack_ids),
            "tags": list(self.tags),
            "references": list(self.references),
            "author": self.author,
            "logsource": self.logsource.label,
            "aggregation": self.aggregation.describe() if self.aggregation else None,
            "timeframe_seconds": int(self.timeframe.total_seconds()) if self.timeframe else None,
            "requires_intel": self.requires_intel,
            "file": str(self.path),
        }


def compile_rule(document: Any, path: Path) -> SigmaRule:
    """Compile one Sigma YAML document. Raises :class:`SigmaError`."""
    kinds: set[str] = set()
    token = _compile_kinds.set(kinds)
    try:
        rule = _compile_rule(document, path)
    finally:
        _compile_kinds.reset(token)
    rule.requires_intel = "intel" in kinds
    return rule


def _compile_rule(document: Any, path: Path) -> SigmaRule:
    if not isinstance(document, Mapping):
        raise SigmaError("document is not a mapping")
    if "correlation" in document:
        raise SigmaError("Sigma correlation documents are not supported yet")
    if document.get("action"):
        raise SigmaError(f"rule collections ('action: {document['action']}') are not supported")
    title = document.get("title")
    if not isinstance(title, str) or not title.strip():
        raise SigmaError("missing 'title'")
    status = str(document.get("status") or "").lower() or None
    if status in ("deprecated", "unsupported"):
        raise SigmaError(f"rule status is '{status}'")
    level = str(document.get("level") or "medium").lower()
    if level not in LEVEL_TO_SEVERITY:
        raise SigmaError(f"unknown level '{level}'")

    logsource = compile_logsource(document.get("logsource"))

    detection = document.get("detection")
    if not isinstance(detection, Mapping):
        raise SigmaError("missing 'detection'")
    if "condition" not in detection:
        raise SigmaError("detection has no 'condition'")
    searches = {
        str(name): compile_search(str(name), node, network=logsource.network)
        for name, node in detection.items()
        if name not in ("condition", "timeframe")
    }
    if not searches:
        raise SigmaError("detection defines no searches")
    matcher, aggregation = compile_condition(detection["condition"], searches)

    raw_timeframe = detection.get("timeframe", document.get("timeframe"))
    timeframe = parse_timeframe(raw_timeframe) if raw_timeframe is not None else None
    group_resolved = field_resolved = None
    if aggregation is not None:
        timeframe = timeframe or DEFAULT_TIMEFRAME
        if aggregation.group_by:
            group_resolved = canonical_field(aggregation.group_by, network=logsource.network)
        if aggregation.field:
            field_resolved = canonical_field(aggregation.field, network=logsource.network)

    tags = tuple(str(t) for t in (document.get("tags") or []) if t is not None)
    references = tuple(str(r) for r in (document.get("references") or []) if r)
    falsepositives = tuple(str(f) for f in (document.get("falsepositives") or []) if f)
    sigma_id = document.get("id")
    return SigmaRule(
        rule_id=rule_id_for(path),
        sigma_id=str(sigma_id) if sigma_id else None,
        title=title.strip()[:200],
        description=str(document.get("description") or "").strip()[:1000],
        level=level,
        severity=LEVEL_TO_SEVERITY[level],
        status=status,
        attack_ids=_attack_ids(tags),
        tags=tags,
        references=references,
        author=str(document.get("author")) if document.get("author") else None,
        falsepositives=falsepositives,
        path=path,
        logsource=logsource,
        matcher=matcher,
        aggregation=aggregation,
        timeframe=timeframe,
        group_resolved=group_resolved,
        field_resolved=field_resolved,
    )


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #


@dataclass
class LoadResult:
    rules: list[SigmaRule] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    directories: list[str] = field(default_factory=list)
    enabled: bool = True

    @property
    def accepts_unparsed(self) -> bool:
        return any(r.logsource.accepts_unparsed for r in self.rules)

    def summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "directories": self.directories,
            "loaded": len(self.rules),
            "skipped": self.skipped,
        }


def _iter_rule_files(directory: Path) -> Iterable[Path]:
    if directory.is_file():
        yield directory
        return
    for path in sorted(directory.rglob("*")):
        if path.suffix.lower() in (".yml", ".yaml") and path.is_file():
            yield path


def load_rules(paths: Iterable[Path | str]) -> LoadResult:
    """Load and compile every Sigma file under ``paths``."""
    import yaml

    result = LoadResult()
    seen_ids: dict[str, Path] = {}
    for raw in paths:
        directory = Path(raw)
        result.directories.append(str(directory))
        if not directory.exists():
            result.skipped.append({"file": str(directory), "reason": "path does not exist"})
            continue
        for path in _iter_rule_files(directory):
            if len(result.rules) >= MAX_RULES:
                result.skipped.append({"file": str(path), "reason": f"rule limit ({MAX_RULES}) reached"})
                continue
            try:
                if path.stat().st_size > MAX_RULE_FILE_BYTES:
                    raise SigmaError("file is larger than 256 KiB")
                with path.open(encoding="utf-8") as handle:
                    documents = [d for d in yaml.safe_load_all(handle) if d is not None]
                if len(documents) != 1:
                    raise SigmaError("multi-document rule files are not supported")
                rule = compile_rule(documents[0], path)
                if rule.rule_id in seen_ids:
                    raise SigmaError(
                        f"rule id {rule.rule_id} is already used by {seen_ids[rule.rule_id].name}"
                    )
            except SigmaError as exc:
                result.skipped.append({"file": str(path), "reason": str(exc)})
                continue
            except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
                reason = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
                result.skipped.append({"file": str(path), "reason": f"unreadable: {reason}"})
                continue
            seen_ids[rule.rule_id] = path
            result.rules.append(rule)
    return result


REPO_ROOT = DEFAULT_RULES_DIR.parents[1]


def display_path(path: Path) -> str:
    """Show a rule path relative to the repository or its rules directory.

    Keeps absolute host paths out of API responses and the UI.
    """
    resolved = Path(path).resolve()
    try:
        return str(resolved.relative_to(REPO_ROOT.resolve()))
    except ValueError:
        pass
    for base in configured_paths():
        try:
            base_resolved = Path(base).resolve()
            relative = resolved.relative_to(base_resolved)
        except (ValueError, OSError):
            continue
        return str(Path(base_resolved.name) / relative) if str(relative) != "." else base_resolved.name
    return resolved.name


def configured_paths() -> list[Path]:
    raw = os.environ.get("GREYWATCH_SIGMA_RULES_DIR", "").strip()
    if not raw:
        return [DEFAULT_RULES_DIR]
    return [Path(part) for part in raw.split(os.pathsep) if part.strip()]


def sigma_enabled() -> bool:
    return os.environ.get("GREYWATCH_SIGMA_ENABLED", "1").strip().lower() not in (
        "0", "false", "no", "off",
    )


# --------------------------------------------------------------------------- #
# Engine (process-wide, reloadable)
# --------------------------------------------------------------------------- #

_lock = threading.RLock()
_engine: LoadResult | None = None


def _register(result: LoadResult) -> None:
    rules.unregister_prefix(RULE_PREFIX)
    for rule in result.rules:
        rules.register_rule(
            rules.Rule(
                id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                attack_id=rule.attack_ids[0] if rule.attack_ids else "",
                threshold=int(rule.aggregation.value) if rule.aggregation else 1,
                window_minutes=(
                    max(1, int(rule.timeframe.total_seconds() // 60)) if rule.timeframe else 0
                ),
                incident_conditions=rules.sigma_incident_conditions,
                evidence=rules.linked_evidence,
                references=rule.references,
            )
        )


def reload() -> LoadResult:
    """(Re)load rules from the configured paths and register them."""
    global _engine
    with _lock:
        if sigma_enabled():
            result = load_rules(configured_paths())
        else:
            result = LoadResult(enabled=False)
        _register(result)
        _engine = result
        logger.info(
            "Sigma: %d rule(s) loaded, %d skipped", len(result.rules), len(result.skipped)
        )
        for skipped in result.skipped:
            logger.debug("Sigma skipped %s: %s", skipped["file"], skipped["reason"])
        return result


def engine() -> LoadResult:
    with _lock:
        return _engine if _engine is not None else reload()


def find(rule_id: str) -> SigmaRule | None:
    return next((r for r in engine().rules if r.rule_id == rule_id), None)


# --------------------------------------------------------------------------- #
# Unparsed log lines
# --------------------------------------------------------------------------- #

_IP_FROM = re.compile(r"\b(?:from|rhost=|src=|SRC=)\s*(?P<ip>[0-9A-Fa-f:.]{3,45})\b")


def _first_ip(text: str) -> str | None:
    match = _IP_FROM.search(text)
    if not match:
        return None
    try:
        return str(ipaddress.ip_address(match.group("ip")))
    except ValueError:
        return None


def _keep_if_matched(event: dict) -> dict | None:
    result = engine()
    if not result.accepts_unparsed:
        return None
    view = EventView(event)
    for rule in result.rules:
        if rule.logsource.accepts_unparsed and rule.matches(view):
            return event
    return None


_ANY_SYSLOG_LINE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+\S"
)
_ANY_ISO_LINE = re.compile(r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+(?P<host>\S+)\s+\S")


def generic_line_event(line: str) -> dict | None:
    """Build a ``linux_log`` event from a raw syslog-style line (no matching).

    Unlike the sshd-specific parsers, this accepts any program: classic syslog
    (``Dec 21 17:13:54 host prog[pid]: ...``), ISO-prefixed journal output, or
    a bare message (timestamped at ingest).
    """
    if not line or not line.strip():
        return None
    from .siem import _normalize_timestamp

    text = line.strip()[:8192]
    timestamp_raw = host = None
    kind = "none"
    for pattern, name in ((_ANY_SYSLOG_LINE, "syslog"), (_ANY_ISO_LINE, "iso")):
        match = pattern.match(text)
        if match:
            timestamp_raw, host, kind = match.group("timestamp"), match.group("host"), name
            break
    try:
        timestamp = _normalize_timestamp(timestamp_raw, syslog=(kind == "syslog"))
    except ValueError:
        timestamp = _normalize_timestamp(None)
    return {
        "timestamp": timestamp,
        "host": host or "unknown",
        "event_type": GENERIC_EVENT_TYPE,
        "username": None,
        "source_ip": _first_ip(text),
        "severity": "info",
        "raw_message": text,
    }


def match_unparsed_line(line: str) -> dict | None:
    """Return a ``linux_log`` event for a raw line some Sigma rule matches."""
    if not engine().accepts_unparsed:
        return None
    event = generic_line_event(line)
    return _keep_if_matched(event) if event else None


def match_unparsed_journal(record: Mapping[str, Any], timestamp: str | None) -> dict | None:
    """Return a ``linux_log`` event for a journal record some Sigma rule matches."""
    if timestamp is None:
        return None
    message = record.get("MESSAGE") or ""
    if isinstance(message, list):
        message = " ".join(str(part) for part in message)
    message = str(message).strip()
    if not message:
        return None
    identifier = record.get("SYSLOG_IDENTIFIER") or record.get("_COMM")
    pid = record.get("_PID") or record.get("SYSLOG_PID")
    tag = f"{identifier}[{pid}]: " if identifier and pid else (f"{identifier}: " if identifier else "")
    raw = f"{tag}{message}"
    event = {
        "timestamp": timestamp,
        "host": record.get("_HOSTNAME") or "unknown",
        "event_type": GENERIC_EVENT_TYPE,
        "username": None,
        "source_ip": _first_ip(message),
        "severity": "info",
        "raw_message": raw,
        "source": "journal" if record.get("__CURSOR") else "test",
        "source_record_id": record.get("__CURSOR"),
    }
    return _keep_if_matched(event)


# --------------------------------------------------------------------------- #
# Detection (runs inside the ingest transaction)
# --------------------------------------------------------------------------- #


def _tables_available(connection: sqlite3.Connection) -> bool:
    try:
        connection.execute("SELECT 1 FROM alert_evidence LIMIT 1").fetchone()
        connection.execute("SELECT 1 FROM sigma_matches LIMIT 1").fetchone()
        return True
    except sqlite3.OperationalError:
        return False


def _utc(value: Any) -> datetime:
    return rules._parse_utc(value)


def _iso(dt: datetime) -> str:
    return rules._iso(dt)


def _alert_key(rule: SigmaRule, view: EventView) -> tuple[str, str | None, str]:
    """Return ``(source_ip, category, label)`` identifying one open alert."""
    if rule.group_resolved is not None:
        values = view.values(rule.group_resolved)
        value = str(values[0]) if values else "-"
        name = rule.aggregation.group_by if rule.aggregation else "group"
        if rule.group_resolved == ("event", "source_ip"):
            return value, None, f"{name}={value}"
        return rules.LOCAL_SOURCE, f"{name}={value}"[:200], f"{name}={value}"
    event = view.event
    if event.get("source_ip"):
        ip = str(event["source_ip"])
        return ip, None, f"source_ip={ip}"
    if event.get("username"):
        label = f"user={event['username']}"
    else:
        label = f"host={event.get('host') or 'unknown'}"
    return rules.LOCAL_SOURCE, label[:200], label


def _upsert_alert(
    connection: sqlite3.Connection,
    rule: SigmaRule,
    key: tuple[str, str | None, str],
    event_ids: list[int],
    triggered_at: str,
    detail: str,
) -> dict | None:
    source_ip, category, label = key
    registry_rule = rules.get_rule(rule.rule_id)
    assert registry_rule is not None
    record = {"source_ip": source_ip, "category": category}
    conditions, values = registry_rule.incident_conditions(record)
    existing = connection.execute(
        "SELECT id, last_triggered_at FROM alerts WHERE rule_id = ? AND status = 'open' AND "
        + " AND ".join(conditions)
        + " ORDER BY id DESC LIMIT 1",
        (rule.rule_id, *values),
    ).fetchone()

    now_iso = _iso(datetime.now(timezone.utc))
    if existing is not None:
        alert_id = existing["id"]
    else:
        cursor = connection.execute(
            """
            INSERT INTO alerts (
                created_at, rule_id, title, severity, source_ip, description,
                event_count, status, last_triggered_at, category
            ) VALUES (?, ?, ?, ?, ?, ?, 0, 'open', ?, ?)
            """,
            (triggered_at, rule.rule_id, rule.title, rule.severity, source_ip, "",
             triggered_at, category),
        )
        alert_id = cursor.lastrowid

    connection.executemany(
        "INSERT OR IGNORE INTO alert_evidence (alert_id, event_id, added_at) VALUES (?, ?, ?)",
        [(alert_id, event_id, now_iso) for event_id in event_ids],
    )
    total = connection.execute(
        "SELECT COUNT(*) FROM alert_evidence WHERE alert_id = ?", (alert_id,)
    ).fetchone()[0]
    attack = f" ATT&CK {', '.join(rule.attack_ids)}." if rule.attack_ids else ""
    description = (
        f"{rule.description or rule.title} Sigma rule '{rule.path.name}' matched "
        f"{total} event(s) for {label}{detail}.{attack}"
    )[:2000]
    if existing is not None:
        old_last = existing["last_triggered_at"]
        new_last = triggered_at if (old_last is None or triggered_at > old_last) else old_last
        connection.execute(
            "UPDATE alerts SET description = ?, event_count = ?, last_triggered_at = ? WHERE id = ?",
            (description, total, new_last, alert_id),
        )
        return None
    connection.execute(
        "UPDATE alerts SET description = ?, event_count = ? WHERE id = ?",
        (description, total, alert_id),
    )
    return {
        "id": alert_id,
        "created_at": triggered_at,
        "rule_id": rule.rule_id,
        "title": rule.title,
        "severity": rule.severity,
        "source_ip": source_ip,
        "description": description,
        "event_count": total,
        "status": "open",
        "last_triggered_at": triggered_at,
        "category": category,
    }


def _evaluate_aggregate(
    connection: sqlite3.Connection,
    rule: SigmaRule,
    matched: list[tuple[EventView, int]],
) -> list[dict]:
    assert rule.aggregation is not None and rule.timeframe is not None
    groups: dict[tuple[str, str | None, str], list[tuple[EventView, int]]] = {}
    rows = []
    for view, event_id in matched:
        key = _alert_key(rule, view)
        groups.setdefault(key, []).append((view, event_id))
        field_value = None
        if rule.field_resolved is not None:
            values = view.values(rule.field_resolved)
            field_value = str(values[0]) if values else None
        rows.append((rule.rule_id, key[2], event_id, _iso(_utc(view.event["timestamp"])), field_value))
    connection.executemany(
        "INSERT OR IGNORE INTO sigma_matches (rule_id, group_key, event_id, matched_at, field_value) "
        "VALUES (?, ?, ?, ?, ?)",
        rows,
    )

    new_alerts: list[dict] = []
    latest_seen: datetime | None = None
    for key, members in groups.items():
        end = max(_utc(view.event["timestamp"]) for view, _ in members)
        latest_seen = end if latest_seen is None or end > latest_seen else latest_seen
        start = end - rule.timeframe
        window = connection.execute(
            "SELECT event_id, field_value FROM sigma_matches WHERE rule_id = ? AND group_key = ? "
            "AND matched_at >= ? AND matched_at <= ?",
            (rule.rule_id, key[2], _iso(start), _iso(end)),
        ).fetchall()
        if rule.field_resolved is not None:
            count = len({row[1] for row in window if row[1] is not None})
            measured = f"{count} distinct {rule.aggregation.field}"
        else:
            count = len(window)
            measured = f"{count} matching event(s)"
        if not rule.aggregation.satisfied(count):
            continue
        seconds = int(rule.timeframe.total_seconds())
        detail = f" ({measured} within {seconds}s; threshold {rule.aggregation.describe()})"
        alert = _upsert_alert(
            connection, rule, key, [row[0] for row in window], _iso(end), detail
        )
        if alert is not None:
            new_alerts.append(alert)

    if latest_seen is not None:
        # Keep one extra timeframe of history for late, out-of-order events.
        horizon = latest_seen - 2 * rule.timeframe
        connection.execute(
            "DELETE FROM sigma_matches WHERE rule_id = ? AND matched_at < ?",
            (rule.rule_id, _iso(horizon)),
        )
    return new_alerts


def evaluate(inserted_events: list[dict], connection: sqlite3.Connection) -> list[dict]:
    """Run every loaded Sigma rule over a stored batch. Returns new alerts."""
    if not inserted_events:
        return []
    result = engine()
    if not result.rules or not _tables_available(connection):
        return []
    views = [(EventView(event), event["id"]) for event in inserted_events if event.get("id")]
    new_alerts: list[dict] = []
    for rule in result.rules:
        try:
            matched = [(view, event_id) for view, event_id in views if rule.matches(view)]
        except Exception:  # a broken rule must never break ingestion
            logger.exception("Sigma rule %s raised during evaluation", rule.rule_id)
            continue
        if not matched:
            continue
        if rule.aggregation is not None:
            new_alerts.extend(_evaluate_aggregate(connection, rule, matched))
            continue
        groups: dict[tuple[str, str | None, str], list[tuple[EventView, int]]] = {}
        for view, event_id in matched:
            groups.setdefault(_alert_key(rule, view), []).append((view, event_id))
        for key, members in groups.items():
            triggered = _iso(max(_utc(view.event["timestamp"]) for view, _ in members))
            alert = _upsert_alert(
                connection, rule, key, [event_id for _, event_id in members], triggered, ""
            )
            if alert is not None:
                new_alerts.append(alert)
    return new_alerts


# --------------------------------------------------------------------------- #
# Offline testing (CLI)
# --------------------------------------------------------------------------- #


def simulate(rule_set: list[SigmaRule], events: list[dict]) -> list[dict]:
    """Evaluate rules over events in memory. Returns would-be alerts."""
    views = [EventView(event) for event in events]
    findings: list[dict] = []
    for rule in rule_set:
        matched = [view for view in views if rule.matches(view)]
        if not matched:
            continue
        if rule.aggregation is None:
            groups: dict[str, list[EventView]] = {}
            for view in matched:
                groups.setdefault(_alert_key(rule, view)[2], []).append(view)
            for label, members in groups.items():
                findings.append({"rule": rule.rule_id, "group": label, "events": len(members),
                                 "sample": members[0].event.get("raw_message")})
            continue
        assert rule.timeframe is not None
        groups_agg: dict[str, list[EventView]] = {}
        for view in matched:
            groups_agg.setdefault(_alert_key(rule, view)[2], []).append(view)
        for label, members in groups_agg.items():
            members.sort(key=lambda v: _utc(v.event["timestamp"]))
            fired = None
            for index, view in enumerate(members):
                end = _utc(view.event["timestamp"])
                window = [m for m in members[: index + 1] if _utc(m.event["timestamp"]) >= end - rule.timeframe]
                if rule.field_resolved is not None:
                    count = len({str(v.values(rule.field_resolved)[0]) for v in window if v.values(rule.field_resolved)})
                else:
                    count = len(window)
                if rule.aggregation.satisfied(count):
                    fired = (count, len(window), view)
            if fired:
                findings.append({"rule": rule.rule_id, "group": label, "events": fired[1],
                                 "count": fired[0], "sample": fired[2].event.get("raw_message")})
    return findings


def _read_events(path: Path) -> list[dict]:
    from .siem import parse_auth_line
    from .suricata import parse_eve_record

    events: list[dict] = []
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("{"):
                try:
                    record = json.loads(stripped)
                except ValueError:
                    record = None
                if record is not None:
                    event = parse_eve_record(record, raw_line=stripped)
                    if event:
                        events.append(event)
                    continue
            event = parse_auth_line(stripped)
            if event is None:
                event = generic_line_event(stripped)
            if event:
                events.append(event)
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m backend.app.sigma",
        description="Validate Sigma rules and test them against log files.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="load rules and report what is supported")
    validate.add_argument("paths", nargs="*", help="rule files or directories (default: configured)")
    validate.add_argument("--strict", action="store_true", help="exit 1 if any rule is skipped")
    test = sub.add_parser("test", help="run rules over a log file (auth log or Suricata eve.json)")
    test.add_argument("rules", help="rule file or directory")
    test.add_argument("log", help="log file: syslog/auth lines and/or EVE JSON lines")
    args = parser.parse_args(argv)

    if args.command == "validate":
        paths = [Path(p) for p in args.paths] or configured_paths()
        result = load_rules(paths)
        for rule in result.rules:
            agg = f"  [{rule.aggregation.describe()} / {int(rule.timeframe.total_seconds())}s]" if rule.aggregation else ""
            print(f"loaded   {rule.rule_id:<48} {rule.severity:<8} {rule.title}{agg}")
        for skipped in result.skipped:
            print(f"skipped  {skipped['file']}: {skipped['reason']}")
        print(f"\n{len(result.rules)} loaded, {len(result.skipped)} skipped")
        return 1 if (args.strict and result.skipped) else 0

    result = load_rules([Path(args.rules)])
    for skipped in result.skipped:
        print(f"skipped  {skipped['file']}: {skipped['reason']}", file=sys.stderr)
    events = _read_events(Path(args.log))
    findings = simulate(result.rules, events)
    print(f"{len(events)} event(s) parsed, {len(result.rules)} rule(s), {len(findings)} alert(s)\n")
    for finding in findings:
        extra = f", count={finding['count']}" if "count" in finding else ""
        print(f"ALERT {finding['rule']}  {finding['group']}  events={finding['events']}{extra}")
        print(f"      {str(finding['sample'])[:160]}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
