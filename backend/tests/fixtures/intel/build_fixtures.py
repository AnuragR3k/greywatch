"""Regenerate the tiny GeoIP/ASN fixtures used by test_intel.py.

Requires the dev-only ``mmdb-writer`` package (not needed at runtime):

    pip install mmdb-writer==0.2.7
    python backend/tests/fixtures/intel/build_fixtures.py

The records mirror the DB-IP Lite schema (which matches GeoLite2's).
"""

from pathlib import Path

from mmdb_writer import MMDBWriter
from netaddr import IPSet

HERE = Path(__file__).resolve().parent

COUNTRIES = {
    "8.8.8.0/24": ("US", "United States", "NA", "North America"),
    "185.220.101.0/24": ("DE", "Germany", "EU", "Europe"),
    "45.155.205.0/24": ("NL", "Netherlands", "EU", "Europe"),
    "2001:4860::/32": ("US", "United States", "NA", "North America"),
}
ASNS = {
    "8.8.8.0/24": (15169, "Google LLC"),
    "185.220.101.0/24": (208294, "Example Tor Relay Network"),
    "45.155.205.0/24": (204957, "Example Bulletproof Hosting"),
    "2001:4860::/32": (15169, "Google LLC"),
}


def build_country(path: Path) -> None:
    writer = MMDBWriter(6, "DBIP-Country-Lite", languages=["en"], description="test fixture", ipv4_compatible=True)
    for network, (iso, name, cont_code, cont_name) in COUNTRIES.items():
        writer.insert_network(
            IPSet([network]),
            {
                "continent": {"code": cont_code, "names": {"en": cont_name}},
                "country": {"iso_code": iso, "names": {"en": name}, "is_in_european_union": iso in ("DE", "NL")},
            },
        )
    writer.to_db_file(str(path))


def build_asn(path: Path) -> None:
    writer = MMDBWriter(6, "DBIP-ASN-Lite", languages=["en"], description="test fixture", ipv4_compatible=True)
    for network, (number, org) in ASNS.items():
        writer.insert_network(
            IPSet([network]),
            {"autonomous_system_number": number, "autonomous_system_organization": org},
        )
    writer.to_db_file(str(path))


if __name__ == "__main__":
    build_country(HERE / "dbip-country-lite.mmdb")
    build_asn(HERE / "dbip-asn-lite.mmdb")
    print("fixtures written to", HERE)
