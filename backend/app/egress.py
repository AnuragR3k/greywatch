"""Outbound request safety for operator-configured URLs (webhook targets).

Greywatch POSTs alerts to whatever webhook URL an operator configures. Without
guard rails that is a server-side request forgery (SSRF) primitive: a target of
``http://127.0.0.1:2019/load`` reaches Caddy's admin API, and
``http://169.254.169.254/`` reaches a cloud metadata service.

Defence in depth, in two layers:

1. :func:`validate_webhook_url` runs when a target is created or updated and
   again before every send. It enforces the scheme, rejects embedded
   credentials, rejects internal hostnames, and rejects literal addresses that
   are not globally routable (including non-canonical IPv4 spellings such as
   ``2130706433`` or ``0x7f.1``).
2. :func:`resolve_public_addresses` runs at send time. The hostname is
   resolved once, *every* returned address must be public, and the caller
   connects to that exact address (with the original ``Host`` header and TLS
   SNI). Pinning the connection to the checked address closes the DNS
   rebinding window between "check" and "connect".

Operators who really do deliver to an internal receiver (a self-hosted chat
server on the LAN, a local test harness) can opt out explicitly:

* ``GREYWATCH_NOTIFY_ALLOW_HTTP=1`` permits plain ``http://`` URLs.
* ``GREYWATCH_NOTIFY_ALLOW_PRIVATE_TARGETS=1`` permits private, loopback and
  link-local destinations.

Both default to off. The module imports only the standard library.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from typing import Callable
from urllib.parse import SplitResult, urlsplit

__all__ = [
    "UnsafeURLError",
    "allow_http",
    "allow_private_targets",
    "is_public_address",
    "pinned_request_parts",
    "resolve_public_addresses",
    "validate_webhook_url",
]

MAX_URL_LENGTH = 2048

#: Hostnames that always mean "this machine" or a cloud metadata endpoint.
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_BLOCKED_SUFFIXES = (".localhost", ".internal", ".local")

# Anything made only of digits, dots and hex markers is an attempt at a
# numeric address. Resolvers accept forms like "2130706433", "0177.0.0.1" and
# "0x7f.1" as 127.0.0.1, which ipaddress does not parse, so such hosts must be
# a canonical dotted quad or they are rejected outright.
_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*\.?$", re.I)

Resolver = Callable[[str, int], list[str]]


class UnsafeURLError(ValueError):
    """The URL is malformed or points somewhere Greywatch will not send to."""


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def allow_http() -> bool:
    return _flag("GREYWATCH_NOTIFY_ALLOW_HTTP")


def allow_private_targets() -> bool:
    return _flag("GREYWATCH_NOTIFY_ALLOW_PRIVATE_TARGETS")


def is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable unicast addresses."""
    if isinstance(address, ipaddress.IPv6Address):
        # ::ffff:127.0.0.1 and friends must be judged as the IPv4 they carry.
        if address.ipv4_mapped is not None:
            return is_public_address(address.ipv4_mapped)
        if address.sixtofour is not None and not is_public_address(address.sixtofour):
            return False
        if address.teredo is not None:
            return False
    return bool(address.is_global) and not address.is_multicast


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return None


def validate_webhook_url(url: object) -> SplitResult:
    """Validate a webhook URL statically. Raises :class:`UnsafeURLError`."""
    if not isinstance(url, str) or not url.strip():
        raise UnsafeURLError("webhook.url is required for a webhook target")
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise UnsafeURLError(f"webhook.url must be at most {MAX_URL_LENGTH} characters")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise UnsafeURLError("webhook.url must not contain whitespace or control characters")

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme == "http":
        if not allow_http():
            raise UnsafeURLError(
                "webhook.url must use https (set GREYWATCH_NOTIFY_ALLOW_HTTP=1 to allow http)"
            )
    elif scheme != "https":
        raise UnsafeURLError("webhook.url must be an https URL")

    if parts.username is not None or parts.password is not None:
        raise UnsafeURLError("webhook.url must not embed credentials; use the webhook secret")

    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise UnsafeURLError("webhook.url must include a host")
    try:
        parts.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError as exc:
        raise UnsafeURLError("webhook.url has an invalid port") from exc

    if allow_private_targets():
        return parts

    literal = _parse_ip(host)
    if literal is not None:
        if not is_public_address(literal):
            raise UnsafeURLError(
                "webhook.url points to a private, loopback or link-local address "
                "(set GREYWATCH_NOTIFY_ALLOW_PRIVATE_TARGETS=1 to allow it)"
            )
        return parts

    if _NUMERIC_HOST.match(host):
        raise UnsafeURLError("webhook.url uses a non-standard numeric address")
    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_SUFFIXES) or "." not in host:
        raise UnsafeURLError(
            "webhook.url points to an internal hostname "
            "(set GREYWATCH_NOTIFY_ALLOW_PRIVATE_TARGETS=1 to allow it)"
        )
    return parts


def _system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in seen:
            seen.append(address)
    return seen


def resolve_public_addresses(
    host: str, port: int, *, resolver: Resolver | None = None
) -> list[str]:
    """Resolve ``host`` and require every answer to be a public address.

    Rejecting the whole name when *any* answer is internal (rather than
    filtering) stops a hostname with one public and one private record from
    being used to reach the private one.
    """
    literal = _parse_ip(host)
    if literal is not None:
        addresses = [str(literal)]
    else:
        try:
            addresses = (resolver or _system_resolver)(host, port)
        except OSError as exc:
            raise UnsafeURLError(f"could not resolve webhook host: {exc}") from exc
    if not addresses:
        raise UnsafeURLError("webhook host did not resolve to any address")
    if allow_private_targets():
        return addresses
    for raw in addresses:
        parsed = _parse_ip(raw)
        if parsed is None or not is_public_address(parsed):
            raise UnsafeURLError(
                "webhook host resolves to a private, loopback or link-local address"
            )
    return addresses


def pinned_request_parts(
    url: str, *, resolver: Resolver | None = None
) -> tuple[str, str, str | None]:
    """Return ``(pinned_url, host_header, sni_hostname)`` for a safe send.

    ``pinned_url`` connects to the vetted IP address; ``host_header`` and
    ``sni_hostname`` keep virtual hosting and TLS certificate verification
    bound to the original hostname.
    """
    parts = validate_webhook_url(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    address = resolve_public_addresses(host, port, resolver=resolver)[0]

    ip = ipaddress.ip_address(address.split("%", 1)[0])
    ip_netloc = f"[{ip}]" if ip.version == 6 else str(ip)
    pinned = parts._replace(netloc=f"{ip_netloc}:{port}").geturl()

    host_header = parts.netloc.rsplit("@", 1)[-1]
    is_literal = _parse_ip(host) is not None
    sni = None if is_literal or parts.scheme.lower() != "https" else host
    return pinned, host_header, sni
