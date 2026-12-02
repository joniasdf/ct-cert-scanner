from datetime import datetime, timedelta, timezone

from ct_cert_scanner.ciphers import weak_cipher_reason
from ct_cert_scanner.findings import build_findings, finalize_host, grade_for
from ct_cert_scanner.models import (
    CertificateObservation,
    CheckObservation,
    Finding,
    HostObservation,
    ProtocolObservation,
)

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def _cert(**overrides):
    data = dict(
        subject="CN=example.com",
        common_name="example.com",
        issuer="CN=R3",
        serial="abc",
        not_before=NOW - timedelta(days=30),
        not_after=NOW + timedelta(days=60),
        dns_names=["example.com"],
        key="EC 256 prime256v1",
        signature_algorithm="sha256",
        hostname_match=True,
        trusted=True,
        trust_stores=["Mozilla"],
        validation_error=None,
        sha1_in_chain=False,
        legacy_symantec=False,
        chain_order_valid=True,
        sct_count=2,
        ocsp_stapled=True,
        ev=False,
        must_staple=False,
    )
    data.update(overrides)
    return CertificateObservation(**data)


def _checks(**overrides):
    data = dict(
        heartbleed=False,
        robot="NOT_VULNERABLE_NO_ORACLE",
        ccs_injection=False,
        compression=False,
        secure_renegotiation=True,
        client_renegotiation_dos=False,
        fallback_scsv=True,
        ems=True,
        early_data=False,
        hsts_present=True,
        hsts_max_age=31536000,
        hsts_include_subdomains=True,
        hsts_preload=False,
    )
    data.update(overrides)
    return CheckObservation(**data)


def _host(**overrides):
    data = dict(
        hostname="example.com",
        port=443,
        status="scanned",
        certificate=_cert(),
        protocols=[
            ProtocolObservation("TLS 1.2", True, ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"], []),
            ProtocolObservation("TLS 1.3", True, ["TLS_AES_128_GCM_SHA256"], []),
            ProtocolObservation("SSL 3.0", False, [], []),
        ],
        checks=_checks(),
    )
    data.update(overrides)
    return HostObservation(**data)


def test_weak_cipher_names():
    assert weak_cipher_reason("TLS_RSA_WITH_RC4_128_SHA") == "RC4/RC2"
    assert weak_cipher_reason("TLS_RSA_WITH_3DES_EDE_CBC_SHA") == "3DES"
    assert weak_cipher_reason("TLS_RSA_WITH_AES_128_GCM_SHA256", key_size=128) is None
    assert (
        weak_cipher_reason("TLS_ECDH_anon_WITH_AES_128_CBC_SHA", is_anonymous=True)
        == "anonymous key exchange"
    )


def test_clean_host_is_grade_a():
    findings = build_findings(_host(), NOW, 30)
    assert findings == []
    assert grade_for("scanned", findings) == "A"


def test_missing_hsts_is_a_low_finding():
    report = finalize_host(_host(checks=_checks(hsts_present=False)), NOW, 30)
    assert report.grade == "B"
    assert any(item.code == "hsts_missing" for item in report.findings)


def test_expired_and_heartbleed_are_critical():
    host = _host(
        certificate=_cert(not_after=NOW - timedelta(days=3)),
        checks=_checks(heartbleed=True),
    )
    report = finalize_host(host, NOW, 30)
    assert report.grade == "F"
    codes = {item.code for item in report.findings}
    assert "cert_expired" in codes
    assert "heartbleed" in codes
    assert report.certificate["attention"] == "expired"


def test_weak_cipher_and_old_tls_stack():
    protocols = [
        ProtocolObservation(
            "TLS 1.0",
            True,
            ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
            ["TLS_RSA_WITH_3DES_EDE_CBC_SHA (3DES)"],
        ),
        ProtocolObservation("TLS 1.2", True, ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"], []),
    ]
    report = finalize_host(_host(protocols=protocols), NOW, 30)
    assert report.grade == "D"
    codes = {item.code for item in report.findings}
    assert "weak_ciphers" in codes
    assert "deprecated_protocol" in codes


def test_dns_failure_is_not_a_failing_grade():
    report = finalize_host(
        HostObservation(
            hostname="gone.example.com",
            port=443,
            status="dns_failure",
            error="Name did not resolve",
        ),
        NOW,
        30,
    )
    assert report.grade == "N/A"
    assert grade_for("scanned", [Finding("info", "x", "x", "x")]) == "A"
