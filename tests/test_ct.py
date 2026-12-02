import json
import urllib.error

from ct_cert_scanner.ct import (
    certspotter_to_rows,
    crtsh_query_urls,
    deduplicate_certificates,
    fetch_json,
    lookup_certificates,
    parse_certificate_rows,
)
from ct_cert_scanner.formatting import parse_timestamp
from ct_cert_scanner.models import CertificateRecord


def _row(**overrides):
    data = {
        "id": 1,
        "common_name": "example.com",
        "issuer_name": 'C=US, O="CLOUDFLARE, INC.", CN=Cloudflare TLS Issuing ECC CA 3',
        "serial_number": "01:EE:E6:AA",
        "not_before": "2026-09-26T22:49:11",
        "not_after": "2026-12-25T22:56:35",
        "name_value": "*.example.com\nexample.com",
    }
    data.update(overrides)
    return data


class _Body:
    def __init__(self, payload: bytes):
        self.payload = payload

    def read(self):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_parse_timestamp_treats_naive_values_as_utc():
    parsed = parse_timestamp("2026-09-26T22:49:11")
    assert parsed is not None
    assert parsed.tzinfo is not None
    assert parsed.year == 2026


def test_urls_include_apex_and_wildcard():
    urls = crtsh_query_urls("example.com", exclude_expired=True)
    assert len(urls) == 2
    assert "q=example.com" in urls[0][1]
    assert "q=%25.example.com" in urls[1][1]
    assert "exclude=expired" in urls[0][1]


def test_dedup_merges_serials_and_names():
    records, truncated = parse_certificate_rows(
        [
            _row(id=1, name_value="example.com"),
            _row(id=2, serial_number="01eee6aa", name_value="*.example.com\nwww.example.com"),
            _row(
                id=3,
                serial_number="abcdabcd",
                name_value="other.example.net",
                common_name="other.example.net",
            ),
            _row(
                id=4,
                serial_number="ffffeeee",
                issuer_name="Issuer Not Found",
                name_value="dev.example.com",
                common_name="dev.example.com",
            ),
            _row(
                id=5,
                serial_number="FF:FF:EE:EE",
                issuer_name="CN=Real CA",
                name_value="dev.example.com",
                common_name="dev.example.com",
            ),
        ],
        domain="example.com",
        limit=10,
    )
    assert truncated is False
    serials = {record.serial_number.replace(":", "").lower() for record in records}
    assert "abcdabcd" not in serials
    example = next(
        record for record in records if "eee6aa" in record.serial_number.replace(":", "").lower()
    )
    assert "www.example.com" in example.names
    assert "*.example.com" in example.names
    dev = next(
        record for record in records if "ffffeeee" in record.serial_number.replace(":", "").lower()
    )
    assert dev.issuer_name == "CN=Real CA"


def test_single_object_payload_is_a_certificate():
    records, _truncated = parse_certificate_rows([_row()], domain="example.com", limit=5)
    assert len(records) == 1
    assert records[0].common_name == "example.com"


def test_fetch_json_retries_then_succeeds():
    calls = {"n": 0}

    def urlopen(_request, timeout):
        assert timeout == 5
        calls["n"] += 1
        if calls["n"] < 3:
            raise urllib.error.URLError("timed out")
        return _Body(json.dumps([_row()]).encode())

    rows = fetch_json(
        "https://crt.sh/?q=example.com&output=json",
        timeout=5,
        retries=3,
        urlopen=urlopen,
        sleep=lambda _seconds: None,
        on_progress=lambda _event: None,
        label="example.com",
    )
    assert calls["n"] == 3
    assert rows[0]["id"] == 1


def test_lookup_uses_postgres_when_json_fails():
    def urlopen(_request, timeout):
        raise urllib.error.URLError("down")

    def postgres(domain, **_kwargs):
        assert domain == "example.com"
        return [_row(), _row(id=9)]

    found = lookup_certificates(
        "example.com",
        retries=2,
        postgres_fallback=True,
        certspotter_fallback=False,
        urlopen=urlopen,
        sleep=lambda _seconds: None,
        postgres_query=postgres,
    )
    assert found.source == "crt.sh Postgres"
    assert len(found.certificates) == 1


def test_empty_json_tries_the_next_source():
    def urlopen(_request, timeout):
        return _Body(b"[]")

    def postgres(_domain, **_kwargs):
        return [_row()]

    def forbidden(*_args, **_kwargs):
        raise AssertionError("certspotter should not run after postgres returns rows")

    found = lookup_certificates(
        "example.com",
        retries=1,
        urlopen=urlopen,
        sleep=lambda _seconds: None,
        postgres_query=postgres,
        certspotter_fetch=forbidden,
    )
    assert found.source == "crt.sh Postgres"
    assert len(found.certificates) == 1


def test_empty_postgres_after_json_failure_uses_certspotter():
    def urlopen(_request, timeout):
        raise urllib.error.URLError("down")

    def postgres(_domain, **_kwargs):
        return []

    def spotter(_domain, **_kwargs):
        return [
            {
                "id": "cs1",
                "dns_names": ["rapanen.fi", "www.rapanen.fi"],
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2026-06-01T00:00:00Z",
                "issuer": {"name": "CN=R3"},
            }
        ]

    found = lookup_certificates(
        "rapanen.fi",
        retries=1,
        urlopen=urlopen,
        sleep=lambda _seconds: None,
        postgres_query=postgres,
        certspotter_fetch=spotter,
    )
    assert found.source == "Cert Spotter"
    assert {name for cert in found.certificates for name in cert.names} >= {
        "rapanen.fi",
        "www.rapanen.fi",
    }
    assert any("no rows" in note for note in found.notes) or any(
        "no rows" in failure for failure in " ".join(found.notes).split(";")
    )


def test_lookup_uses_certspotter_last():
    def urlopen(_request, timeout):
        raise urllib.error.URLError("down")

    def postgres(_domain, **_kwargs):
        raise RuntimeError("database closed")

    def spotter(_domain, **_kwargs):
        return [
            {
                "id": "cs1",
                "dns_names": ["example.com", "www.example.com"],
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2026-04-01T00:00:00Z",
                "issuer": {"name": "CN=R3"},
            }
        ]

    found = lookup_certificates(
        "example.com",
        retries=1,
        urlopen=urlopen,
        sleep=lambda _seconds: None,
        postgres_query=postgres,
        certspotter_fetch=spotter,
    )
    assert found.source == "Cert Spotter"
    assert found.certificates[0].names == ["example.com", "www.example.com"]


def test_certspotter_mapping():
    rows = certspotter_to_rows(
        [{"id": "1", "dns_names": ["a.example.com"], "issuer": {"name": "CN=R3"}}]
    )
    assert rows[0]["name_value"] == "a.example.com"
    assert rows[0]["issuer_name"] == "CN=R3"


def test_dedup_without_serial_uses_id():
    first = CertificateRecord(None, "example.com", "CN=A", "", None, None, ["example.com"])
    second = CertificateRecord("9", "example.com", "CN=A", "", None, None, ["www.example.com"])
    # Distinct keys when there is no serial and no shared id.
    assert len(deduplicate_certificates([first, second])) == 2
    again = CertificateRecord(
        "9", "example.com", "Issuer Not Found", "", None, None, ["dev.example.com"]
    )
    merged = deduplicate_certificates([second, again])
    assert len(merged) == 1
    assert "dev.example.com" in merged[0].names
    assert merged[0].issuer_name == "CN=A"
