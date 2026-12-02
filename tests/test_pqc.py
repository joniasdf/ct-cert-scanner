from ct_cert_scanner.formatting import estimate_eta, format_duration
from ct_cert_scanner.models import ProgressEvent
from ct_cert_scanner.pqc import is_hybrid_group, parse_s_client_output, pqc_label, probe_pqc


def test_hybrid_group_names():
    assert is_hybrid_group("X25519MLKEM768")
    assert is_hybrid_group("SecP256r1MLKEM768")
    assert is_hybrid_group("X25519Kyber768Draft00")
    assert not is_hybrid_group("MLKEM768")
    assert not is_hybrid_group("X25519")
    assert not is_hybrid_group("")


def test_parse_negotiated_hybrid_group():
    parsed = parse_s_client_output(
        "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n"
    )
    assert parsed["supported"] is True
    assert parsed["group"] == "X25519MLKEM768"
    assert "classical" in parsed["detail"]


def test_parse_handshake_failure_is_classical():
    parsed = parse_s_client_output("ssl/tls alert handshake failure: alert number 40")
    assert parsed["supported"] is False
    assert parsed["group"] is None
    assert pqc_label(parsed) == "classical only"


def test_probe_uses_injected_openssl(monkeypatch):
    monkeypatch.setattr("ct_cert_scanner.pqc.find_pqc_openssl", lambda: "/usr/bin/openssl")
    monkeypatch.setattr(
        "ct_cert_scanner.pqc.hybrid_groups",
        lambda _path: ["X25519MLKEM768", "SecP256r1MLKEM768"],
    )

    class Result:
        returncode = 0
        stdout = b"Negotiated TLS1.3 group: SecP256r1MLKEM768\n"
        stderr = b""

    seen = {}

    def fake_run(command, **_kwargs):
        seen["command"] = command
        return Result()

    monkeypatch.setattr("ct_cert_scanner.pqc.subprocess.run", fake_run)
    result = probe_pqc("cloudflare.com", 443, timeout=5)
    assert result["supported"] is True
    assert result["group"] == "SecP256r1MLKEM768"
    assert "-groups" in seen["command"]
    assert "X25519MLKEM768:SecP256r1MLKEM768" in seen["command"]
    assert seen["command"][seen["command"].index("-servername") + 1] == "cloudflare.com"


def test_probe_without_openssl_is_not_tested(monkeypatch):
    monkeypatch.setattr("ct_cert_scanner.pqc.find_pqc_openssl", lambda: None)
    result = probe_pqc("example.com", 443)
    assert result["supported"] is None
    assert "OpenSSL 3.5" in result["detail"]
    assert pqc_label(result) == "not tested"


def test_duration_and_eta():
    assert format_duration(12.2) == "12s"
    assert format_duration(65) == "1m 05s"
    assert estimate_eta(10, 0, 4) is None
    assert estimate_eta(10, 4, 4) is None
    assert estimate_eta(10, 2, 4) == 10


def test_progress_event_keeps_timeline_fields():
    payload = ProgressEvent(
        phase="ct",
        message="Still waiting on crt.sh JSON for rapanen.fi (6s)",
        status="waiting",
        elapsed_s=6.2,
        hosts_done=1,
        hosts_total=4,
        quiet=False,
    ).to_dict()
    assert payload["phase"] == "ct"
    assert "crt.sh JSON" in payload["message"]
    assert payload["elapsed_s"] == 6.2
    assert payload["hosts_total"] == 4
    assert "ts" in payload
