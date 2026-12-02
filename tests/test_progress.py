import io
import urllib.error

from ct_cert_scanner.ct import fetch_json
from ct_cert_scanner.models import (
    CheckObservation,
    HostObservation,
    ProgressEvent,
    ProtocolObservation,
)
from ct_cert_scanner.scanner import _summarize_group


class _Body:
    def __init__(self, payload: bytes):
        self.payload = payload

    def read(self):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_ct_progress_names_the_source_and_the_retry():
    calls = {"n": 0}

    def urlopen(_request, timeout):
        calls["n"] += 1
        if calls["n"] == 1:
            raise urllib.error.HTTPError(
                "https://crt.sh/", 502, "Bad Gateway", hdrs=None, fp=io.BytesIO(b"")
            )
        return _Body(b'[{"id": 1, "name_value": "example.com"}]')

    events: list[ProgressEvent] = []
    rows = fetch_json(
        "https://crt.sh/?q=example.com&output=json",
        timeout=5,
        retries=2,
        urlopen=urlopen,
        sleep=lambda _seconds: None,
        on_progress=events.append,
        label="crt.sh JSON for example.com",
    )
    assert len(rows) == 1
    messages = [event.message for event in events]
    assert any("Querying crt.sh JSON for example.com (attempt 1 of 2)" in item for item in messages)
    assert any("502" in item and "Retry 2 of 2" in item for item in messages)
    assert any("returned 1 row" in item for item in messages)


def test_cipher_summary_lists_versions():
    observation = HostObservation(
        hostname="example.com",
        port=443,
        status="scanned",
        protocols=[
            ProtocolObservation("TLS 1.3", True, ["TLS_AES_128_GCM_SHA256"], []),
            ProtocolObservation("TLS 1.2", True, ["a", "b"], []),
        ],
        checks=CheckObservation(),
    )
    text = _summarize_group("ciphers", observation)
    assert "TLS 1.3 (1)" in text
    assert "TLS 1.2 (2)" in text
    assert "no weak ciphers" in text
