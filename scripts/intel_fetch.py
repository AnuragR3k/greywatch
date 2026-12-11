#!/usr/bin/env python3
"""Download free GeoIP, ASN and threat-intel blocklists for Greywatch.

    python3 scripts/intel_fetch.py                 # into the configured intel dir
    python3 scripts/intel_fetch.py --dir /data/intel --no-geo

Sources (no account or API key needed):

* DB-IP Lite country + ASN databases (CC BY 4.0, monthly):
  https://db-ip.com/db/lite.php -- Greywatch shows the required
  "IP Geolocation by DB-IP" attribution wherever results appear.
* FireHOL blocklists (https://iplists.firehol.org): Level 1 (Spamhaus DROP,
  DShield, Feodo C2, bogons), Tor exit nodes, blocklist.de SSH attackers.

Every file is downloaded to a temporary name, validated (the MaxMind database
must open; a list must contain entries) and only then moved into place, so a
failed or partial download never replaces a good file. A running Greywatch
picks up new files within a minute. Run it daily from cron or a systemd timer;
blocklists change constantly, DB-IP monthly.
"""

from __future__ import annotations

import argparse
import gzip
import os
import shutil
import sys
import tempfile
import urllib.request
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

USER_AGENT = "Greywatch-intel-fetch/1 (+https://github.com/AnuragR3k/greywatch)"
TIMEOUT = 60
DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
DBIP_KINDS = ("country", "asn")
FIREHOL_URL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/{name}"
FIREHOL_LISTS = ("firehol_level1.netset", "tor_exits.ipset", "blocklist_de_ssh.ipset")
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024


def _months(today: date) -> list[str]:
    """This month, then last month (early in a month the new file may lag)."""
    previous = date(today.year - 1, 12, 1) if today.month == 1 else date(today.year, today.month - 1, 1)
    return [today.strftime("%Y-%m"), previous.strftime("%Y-%m")]


def _download(url: str, target: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response, target.open("wb") as out:
        total = 0
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_DOWNLOAD_BYTES:
                raise ValueError(f"{url} is larger than {MAX_DOWNLOAD_BYTES} bytes")
            out.write(chunk)


def _install(tmp: Path, final: Path) -> None:
    os.chmod(tmp, 0o644)
    os.replace(tmp, final)


def fetch_dbip(directory: Path, kind: str, today: date) -> str:
    import maxminddb

    final = directory / f"dbip-{kind}-lite.mmdb"
    errors = []
    for month in _months(today):
        url = DBIP_URL.format(kind=kind, month=month)
        with tempfile.TemporaryDirectory(dir=directory) as scratch:
            compressed = Path(scratch) / "db.mmdb.gz"
            plain = Path(scratch) / "db.mmdb"
            try:
                _download(url, compressed)
                with gzip.open(compressed, "rb") as source, plain.open("wb") as out:
                    shutil.copyfileobj(source, out)
                reader = maxminddb.open_database(str(plain))
                database_type = reader.metadata().database_type
                reader.close()
            except Exception as exc:  # network error, bad gzip, not a MaxMind DB ...
                errors.append(f"{month}: {exc}")
                continue
            _install(plain, final)
            return f"{final.name} ({database_type}, {month})"
    raise RuntimeError(f"DB-IP {kind}: " + "; ".join(errors))


def fetch_list(directory: Path, name: str) -> str:
    from backend.app.intel import Blocklist

    final = directory / name
    with tempfile.TemporaryDirectory(dir=directory) as scratch:
        tmp = Path(scratch) / name
        _download(FIREHOL_URL.format(name=name), tmp)
        entries = Blocklist.load(tmp).entries
        if entries == 0:
            raise RuntimeError(f"{name}: downloaded list has no entries")
        _install(tmp, final)
    return f"{name} ({entries} entries)"


def main() -> int:
    from backend.app.intel import intel_dir

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, default=None, help="target directory (default: GREYWATCH_INTEL_DIR or <db dir>/intel)")
    parser.add_argument("--no-geo", action="store_true", help="skip the DB-IP GeoIP/ASN databases")
    parser.add_argument("--no-lists", action="store_true", help="skip the FireHOL blocklists")
    args = parser.parse_args()

    directory = args.dir or intel_dir()
    directory.mkdir(parents=True, exist_ok=True)
    failures = 0
    if not args.no_geo:
        for kind in DBIP_KINDS:
            try:
                print("ok   ", fetch_dbip(directory, kind, date.today()))
            except Exception as exc:  # report and continue with the rest
                failures += 1
                print("FAIL ", exc, file=sys.stderr)
    if not args.no_lists:
        for name in FIREHOL_LISTS:
            try:
                print("ok   ", fetch_list(directory, name))
            except Exception as exc:
                failures += 1
                print("FAIL ", f"{name}: {exc}", file=sys.stderr)
    print(f"\nIntel directory: {directory}")
    if not args.no_geo:
        print("GeoIP data: IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
