"""Domain normalization and hostname planning.

Wildcards are recorded, never dialed. The base name under the wildcard is
scanned when it is a real hostname inside the requested domain.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from ct_cert_scanner.models import NameNote

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_EMAIL = re.compile(r"^[^@\s/]+@[^@\s/]+$")


class DomainError(ValueError):
    """The user supplied a domain or option this scanner will not accept."""


def normalize_domain(raw: str) -> str:
    """Turn a prompt or URL-ish input into an ASCII domain name."""
    value = (raw or "").strip()
    if not value:
        raise DomainError("A domain name is required.")
    value = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", value)
    value = value.split("/")[0].split("?")[0].split("#")[0]
    if value.startswith("["):
        raise DomainError("IP addresses are not a Certificate Transparency search.")
    if value.count(":") == 1:
        host, _, port = value.rpartition(":")
        if port.isdigit():
            value = host
    if value.startswith("*."):
        value = value[2:]
    value = value.strip(".").lower()
    if any(char.isspace() for char in value) or "@" in value:
        raise DomainError(f"{raw!r} is not a domain name.")
    try:
        ascii_name = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DomainError(f"{raw!r} is not a valid domain name.") from exc
    _require_hostname(ascii_name, what="domain")
    try:
        ipaddress.ip_address(ascii_name)
    except ValueError:
        pass
    else:
        raise DomainError("IP addresses are not a Certificate Transparency search.")
    if ascii_name.count(".") < 1:
        raise DomainError("Use a full domain such as example.com.")
    return ascii_name


def _require_hostname(ascii_name: str, *, what: str) -> None:
    if not ascii_name or len(ascii_name) > 253:
        raise DomainError(f"That {what} is empty or too long.")
    labels = ascii_name.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        raise DomainError(f"{ascii_name!r} is not a valid {what}.")


def ascii_hostname(name: str) -> str | None:
    """Return the A-label form, or None when the name is not a hostname."""
    text = name.strip().lower().rstrip(".")
    if not text or "*" in text or "@" in text or any(char.isspace() for char in text):
        return None
    if "/" in text or "\\" in text or text.startswith("."):
        return None
    try:
        ipaddress.ip_address(text)
        return None
    except ValueError:
        pass
    try:
        ascii_name = text.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    try:
        _require_hostname(ascii_name, what="hostname")
    except DomainError:
        return None
    return ascii_name


def in_scope(name: str, domain: str) -> bool:
    """True when name is the domain or a subdomain of it."""
    candidate = name.lower().rstrip(".")
    root = domain.lower().rstrip(".")
    return candidate == root or candidate.endswith("." + root)


def hostname_matches(hostname: str, presented_names: list[str]) -> bool:
    """RFC 6125-style match: exact name, or a single leftmost wildcard label."""
    host = hostname.lower().rstrip(".")
    for raw in presented_names:
        name = raw.strip().lower().rstrip(".")
        if name.startswith("*."):
            base = name[2:]
            suffix = "." + base
            if host.endswith(suffix):
                leftmost = host[: -len(suffix)]
                if leftmost and "." not in leftmost:
                    return True
        elif name == host:
            return True
    return False


def split_certificate_names(name_value: str | None, common_name: str | None) -> list[str]:
    """Names from crt.sh `name_value` (newline separated) plus the common name."""
    found: list[str] = []
    blob = name_value or ""
    for line in blob.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        item = line.strip().strip(".").strip()
        if item.lower().startswith("dns:"):
            item = item[4:].strip()
        if item:
            found.append(item)
    if common_name:
        cn = common_name.strip()
        if cn and cn not in found:
            found.insert(0, cn)
    deduped: list[str] = []
    seen: set[str] = set()
    for item in found:
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


@dataclass
class ScanPlan:
    targets: list[str] = field(default_factory=list)
    notes: list[NameNote] = field(default_factory=list)

    @property
    def wildcard_notes(self) -> list[NameNote]:
        return [note for note in self.notes if note.kind == "wildcard"]


def build_scan_plan(names: list[str], domain: str, max_hosts: int) -> ScanPlan:
    """Deduplicate names, keep wildcards as notes, and cap concrete scan targets."""
    targets: list[str] = []
    seen_targets: set[str] = set()
    notes: list[NameNote] = []
    seen_notes: set[tuple[str, str]] = set()

    def add_target(hostname: str) -> None:
        if hostname not in seen_targets:
            seen_targets.add(hostname)
            targets.append(hostname)

    def add_note(name: str, kind: str, detail: str) -> None:
        key = (kind, name.lower())
        if key in seen_notes:
            return
        seen_notes.add(key)
        notes.append(NameNote(name=name, kind=kind, detail=detail))

    for raw in names:
        text = raw.strip()
        lowered = text.lower().rstrip(".")
        if not lowered:
            continue
        if _EMAIL.match(lowered) or lowered.startswith("email:"):
            add_note(text, "ignored", "Email addresses are not scanned.")
            continue
        if lowered.startswith("*."):
            base_raw = lowered[2:]
            base = ascii_hostname(base_raw)
            display = "*." + (base or base_raw)
            if base is None or not in_scope(base, domain):
                add_note(
                    display,
                    "ignored",
                    "Wildcard is not a scannable name under this domain.",
                )
                continue
            add_note(
                display,
                "wildcard",
                f"Wildcard names cannot be scanned directly. {base} is scanned instead.",
            )
            add_target(base)
            continue
        if "*" in lowered:
            add_note(text, "ignored", "Not a hostname.")
            continue
        hostname = ascii_hostname(lowered)
        if hostname is None:
            add_note(text, "ignored", "Not a hostname.")
            continue
        if not in_scope(hostname, domain):
            add_note(hostname, "ignored", "Name is not part of this domain.")
            continue
        add_target(hostname)

    def sort_key(hostname: str) -> tuple[int, str]:
        if hostname == domain:
            return (0, hostname)
        if hostname == "www." + domain:
            return (1, hostname)
        return (2, hostname)

    ordered = sorted(targets, key=sort_key)
    if max_hosts < 0:
        raise DomainError("max hosts cannot be negative.")
    kept = ordered[:max_hosts]
    for leftover in ordered[max_hosts:]:
        add_note(
            leftover,
            "capped",
            f"Not scanned because the host cap is {max_hosts}.",
        )
    return ScanPlan(targets=kept, notes=notes)


def relevant_to_domain(names: list[str], domain: str) -> bool:
    """Keep a certificate only when one of its identities belongs to the domain."""
    for raw in names:
        text = raw.strip().lower().rstrip(".")
        if not text:
            continue
        if text.startswith("*."):
            base = ascii_hostname(text[2:])
            if base and in_scope(base, domain):
                return True
            continue
        if _EMAIL.match(text):
            mailbox_domain = text.split("@", 1)[1]
            host = ascii_hostname(mailbox_domain)
            if host and in_scope(host, domain):
                return True
            continue
        host = ascii_hostname(text)
        if host and in_scope(host, domain):
            return True
        # Common names sometimes contain the domain as a suffix without being a hostname.
        if text == domain or text.endswith("." + domain):
            return True
    return False
