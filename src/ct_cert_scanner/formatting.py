"""Small pure helpers shared by parsing, reports, and the web UI."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def isoformat(value: datetime | None) -> str | None:
    if value is None:
        return None
    return ensure_utc(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(value: Any) -> datetime | None:
    """Parse crt.sh / Cert Spotter timestamps. Naive values are treated as UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return ensure_utc(value)
    text = str(value).strip()
    if not text or text.lower() in {"null", "none"}:
        return None
    text = text.replace("Z", "+00:00")
    try:
        return ensure_utc(datetime.fromisoformat(text))
    except ValueError:
        pass
    candidate = text
    for suffix in ("+00:00", "-00:00"):
        if candidate.endswith(suffix):
            candidate = candidate[: -len(suffix)]
    # Drop a numeric offset such as +0000 when fromisoformat rejected the value.
    candidate = re.sub(r"[+-]\d{2}:?\d{2}$", "", candidate)
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            return ensure_utc(datetime.strptime(candidate, fmt))
        except ValueError:
            continue
    return None


def validity(not_before: datetime | None, not_after: datetime | None, now: datetime) -> str:
    if not_before is None or not_after is None:
        return "unknown"
    now = ensure_utc(now)
    if now < ensure_utc(not_before):
        return "not_yet_valid"
    if now > ensure_utc(not_after):
        return "expired"
    return "valid"


def days_remaining(not_after: datetime | None, now: datetime) -> int | None:
    if not_after is None:
        return None
    delta = ensure_utc(not_after) - ensure_utc(now)
    return int(delta.total_seconds() // 86400)


def attention(status: str, days: int | None, expiry_days: int) -> str:
    if status == "expired":
        return "expired"
    if status == "not_yet_valid":
        return "not_yet_valid"
    if status == "valid" and days is not None and days <= expiry_days:
        return "expiring"
    if status == "valid":
        return "valid"
    return "unknown"


def issuer_cn(issuer: str) -> str:
    """Pull CN from an RFC 4514 issuer string, respecting quoted commas."""
    if not issuer:
        return ""
    parts: list[str] = []
    current: list[str] = []
    in_quotes = False
    for char in issuer:
        if char == '"':
            in_quotes = not in_quotes
            current.append(char)
        elif char == "," and not in_quotes:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current:
        parts.append("".join(current).strip())
    for part in parts:
        if part.upper().startswith("CN="):
            return part[3:].strip().strip('"')
    return issuer


def normalize_serial(serial: str | None) -> str:
    if not serial:
        return ""
    return re.sub(r"[^0-9a-f]", "", str(serial).lower())


def short(text: str | None, limit: int = 180) -> str:
    if not text:
        return ""
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= limit:
        return compact
    return compact[: limit - 1].rstrip() + "…"


def plural(count: int, singular: str, plural_form: str | None = None) -> str:
    word = singular if count == 1 else (plural_form or singular + "s")
    return f"{count} {word}"


def format_duration(seconds: float | None) -> str:
    """Short elapsed or remaining time, such as ``12s`` or ``1m 05s``."""
    if seconds is None:
        return ""
    total = max(0, int(round(seconds)))
    if total < 60:
        return f"{total}s"
    minutes, secs = divmod(total, 60)
    return f"{minutes}m {secs:02d}s"


def estimate_eta(elapsed_s: float, done: int, total: int) -> float | None:
    """Linear ETA once some work has finished and some remains."""
    if done <= 0 or total <= done or elapsed_s <= 0:
        return None
    return elapsed_s / done * (total - done)
