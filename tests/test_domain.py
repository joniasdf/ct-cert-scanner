from ct_cert_scanner.domain import (
    DomainError,
    build_scan_plan,
    hostname_matches,
    normalize_domain,
    split_certificate_names,
)


def test_normalize_domain_strips_url_and_wildcard():
    assert normalize_domain("https://Example.COM:443/path") == "example.com"
    assert normalize_domain("*.example.com") == "example.com"
    assert normalize_domain("  example.com. ") == "example.com"


def test_normalize_domain_rejects_junk():
    for raw in ("", "not a domain", "example", "user@example.com", "http://1.2.3.4"):
        try:
            normalize_domain(raw)
        except DomainError:
            continue
        raise AssertionError(raw)


def test_split_names_keeps_wildcard_and_drops_duplicate_case():
    names = split_certificate_names("Example.com\n*.example.com\nexample.com\n", "example.com")
    assert names == ["Example.com", "*.example.com"]


def test_hostname_match_is_single_label():
    assert hostname_matches("www.example.com", ["*.example.com", "example.com"])
    assert not hostname_matches("a.b.example.com", ["*.example.com"])
    assert hostname_matches("example.com", ["example.com"])
    assert not hostname_matches("example.com", ["*.example.com"])


def test_scan_plan_wildcards_emails_and_cap():
    plan = build_scan_plan(
        [
            "example.com",
            "*.example.com",
            "WWW.Example.com",
            "user@example.com",
            "other.example.net",
            "dev.example.com",
            "as207960 test intermediate - example.com",
            "m.testexample.com",
        ],
        "example.com",
        max_hosts=2,
    )
    assert plan.targets == ["example.com", "www.example.com"]
    kinds = {note.kind for note in plan.notes}
    assert "wildcard" in kinds
    assert "ignored" in kinds
    assert "capped" in kinds
    capped = [note.name for note in plan.notes if note.kind == "capped"]
    assert capped == ["dev.example.com"]
    ignored = {note.name for note in plan.notes if note.kind == "ignored"}
    assert "user@example.com" in ignored
    assert "other.example.net" in ignored
    assert "m.testexample.com" in ignored
