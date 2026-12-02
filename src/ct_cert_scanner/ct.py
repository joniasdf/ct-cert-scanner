"""Certificate Transparency lookup.

crt.sh's JSON API is tried first, with retries, because it is the simplest
complete source. When that API is down or returns an unusable body, the same
search is sent to crt.sh's public read-only Postgres database, then to the
Cert Spotter issuance API.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ct_cert_scanner import __version__
from ct_cert_scanner.domain import relevant_to_domain, split_certificate_names
from ct_cert_scanner.formatting import format_duration, normalize_serial, parse_timestamp, short
from ct_cert_scanner.models import CertificateRecord, ProgressEvent

USER_AGENT = f"ct-cert-scanner/{__version__} (certificate transparency review)"
CRTSH_JSON = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"

SleepFn = Callable[[float], None]
UrlOpen = Callable[..., Any]
PostgresQuery = Callable[..., list[dict[str, Any]]]
ProgressFn = Callable[[ProgressEvent], None]


class CtSourceError(RuntimeError):
    """One CT source failed after its own retries."""


class CtLookupError(RuntimeError):
    """Every configured CT source failed."""


def _brief_error(exc: BaseException) -> str:
    """One line, so a Postgres refusal does not dump a traceback into the report."""
    text = " ".join(str(exc).split())
    lowered = text.lower()
    if "max_client_conn" in lowered or "no more connections" in lowered:
        return "no more connections allowed"
    if "network is unreachable" in lowered:
        return "network unreachable"
    if "bad gateway" in lowered:
        return "bad gateway"
    if "timed out" in lowered or "timeout" in lowered:
        return "timed out"
    return short(text, 160) or exc.__class__.__name__


@dataclass
class CtLookup:
    source: str
    certificates: list[CertificateRecord]
    notes: list[str] = field(default_factory=list)
    truncated: bool = False


def crtsh_query_urls(domain: str, *, exclude_expired: bool) -> list[tuple[str, str]]:
    """Apex query plus a `%.domain` query so subdomains are included."""
    from urllib.parse import urlencode

    urls: list[tuple[str, str]] = []
    for label, query in (
        (domain, domain),
        (f"%.{domain}", f"%.{domain}"),
    ):
        params: dict[str, str] = {"q": query, "output": "json"}
        if exclude_expired:
            params["exclude"] = "expired"
        urls.append((label, CRTSH_JSON + "?" + urlencode(params)))
    return urls


def _noop_progress(_event: ProgressEvent) -> None:
    return None


def _sleep_default(seconds: float) -> None:
    import time

    time.sleep(seconds)


def run_with_ticks(action, on_tick, interval: float = 2.0):
    """Run ``action`` and call ``on_tick(elapsed)`` every ``interval`` seconds until it returns."""
    started = time.monotonic()
    outcome: dict[str, Any] = {}

    def runner() -> None:
        try:
            outcome["value"] = action()
        except Exception as exc:
            outcome["exc"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    while thread.is_alive():
        thread.join(interval)
        if thread.is_alive():
            on_tick(time.monotonic() - started)
    elapsed = time.monotonic() - started
    if "exc" in outcome:
        raise outcome["exc"]
    return outcome.get("value"), elapsed


def fetch_json(
    url: str,
    *,
    timeout: float,
    retries: int,
    urlopen: UrlOpen,
    sleep: SleepFn,
    on_progress: ProgressFn,
    label: str,
) -> list[dict[str, Any]]:
    """GET a JSON document, retrying the timeouts and error pages crt.sh is known for."""
    last_error = "no response"
    for attempt in range(1, retries + 1):
        attempt_label = f"{label} (attempt {attempt} of {retries})"
        on_progress(
            ProgressEvent(
                phase="ct",
                message=f"Querying {attempt_label}",
                completed=attempt - 1,
                total=retries,
                status="querying",
            )
        )

        def once() -> bytes:
            request = urllib.request.Request(
                url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "application/json",
                },
            )
            with urlopen(request, timeout=timeout) as response:
                return response.read()

        started = time.monotonic()
        try:
            raw, elapsed = run_with_ticks(
                once,
                lambda waited, attempt_label=attempt_label, attempt=attempt: on_progress(
                    ProgressEvent(
                        phase="ct",
                        message=f"Still waiting on {attempt_label} ({format_duration(waited)})",
                        completed=attempt - 1,
                        total=retries,
                        elapsed_s=waited,
                        status="waiting",
                    )
                ),
            )
            if not raw or not raw.strip():
                raise CtSourceError("empty response")
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise CtSourceError("response was not JSON") from exc
            rows = _coerce_json_rows(payload)
            noun = "row" if len(rows) == 1 else "rows"
            on_progress(
                ProgressEvent(
                    phase="ct",
                    message=f"{label} returned {len(rows)} {noun} in {format_duration(elapsed)}",
                    completed=attempt,
                    total=retries,
                    elapsed_s=elapsed,
                    status="result",
                )
            )
            return rows
        except CtSourceError as exc:
            last_error = str(exc)
            elapsed = time.monotonic() - started
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code} {exc.reason}".strip()
            elapsed = time.monotonic() - started
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", None) or exc
            last_error = str(reason)
            elapsed = time.monotonic() - started
        if attempt < retries:
            delay = min(20.0, 1.5 * (2 ** (attempt - 1)))
            on_progress(
                ProgressEvent(
                    phase="ct",
                    message=(
                        f"{attempt_label} failed after {format_duration(elapsed)}: {last_error}. "
                        f"Retry {attempt + 1} of {retries} in {delay:.0f}s"
                    ),
                    completed=attempt,
                    total=retries,
                    status="retry",
                    detail=last_error,
                )
            )
            sleep(delay)
    raise CtSourceError(f"{label} failed after {retries} attempts: {last_error}")


def _coerce_json_rows(payload: Any) -> list[dict[str, Any]]:
    if payload is None:
        return []
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        if any(key in payload for key in ("name_value", "common_name", "id", "dns_names")):
            return [payload]
        message = payload.get("error") or payload.get("message") or "unexpected JSON object"
        raise CtSourceError(str(message))
    raise CtSourceError("unexpected JSON type")


def parse_certificate_rows(
    rows: list[dict[str, Any]],
    *,
    domain: str,
    limit: int,
) -> tuple[list[CertificateRecord], bool]:
    """Normalize, drop unrelated identities, deduplicate, and cap the result."""
    parsed: list[CertificateRecord] = []
    for row in rows:
        record = _row_to_record(row)
        if record is None:
            continue
        if not relevant_to_domain(
            record.names or ([record.common_name] if record.common_name else []), domain
        ):
            continue
        parsed.append(record)
    deduped = deduplicate_certificates(parsed)
    deduped.sort(
        key=lambda item: item.not_before.timestamp() if item.not_before else 0, reverse=True
    )
    truncated = len(deduped) > limit
    return deduped[:limit], truncated


def _row_to_record(row: dict[str, Any]) -> CertificateRecord | None:
    names = split_certificate_names(
        _as_text(row.get("name_value")),
        _as_text(row.get("common_name")),
    )
    if not names and not row.get("common_name"):
        return None
    cert_id = row.get("id")
    return CertificateRecord(
        cert_id=str(cert_id) if cert_id not in (None, "") else None,
        common_name=_as_text(row.get("common_name")) or (names[0] if names else ""),
        issuer_name=_as_text(row.get("issuer_name")) or "Unknown issuer",
        serial_number=_as_text(row.get("serial_number")),
        not_before=parse_timestamp(row.get("not_before")),
        not_after=parse_timestamp(row.get("not_after")),
        names=names,
    )


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def deduplicate_certificates(records: list[CertificateRecord]) -> list[CertificateRecord]:
    """Collapse repeat log entries of the same certificate.

    crt.sh often returns one row per log. Rows that share a serial number are
    treated as the same certificate; names are unioned and the more complete
    issuer and dates are kept. Rows without a usable serial fall back to the
    crt.sh certificate id.
    """
    order: list[str] = []
    merged: dict[str, CertificateRecord] = {}
    serial_index: dict[str, str] = {}

    for record in records:
        serial = normalize_serial(record.serial_number)
        key: str | None = None
        if len(serial) >= 8 and serial in serial_index:
            key = serial_index[serial]
        elif record.cert_id and f"id:{record.cert_id}" in merged and len(serial) < 8:
            key = f"id:{record.cert_id}"
        if key is None:
            if len(serial) >= 8:
                key = f"serial:{serial}"
                serial_index[serial] = key
            elif record.cert_id:
                key = f"id:{record.cert_id}"
            else:
                fingerprint = "|".join(
                    [
                        record.common_name.lower(),
                        record.issuer_name.lower(),
                        record.not_before.isoformat() if record.not_before else "",
                        record.not_after.isoformat() if record.not_after else "",
                    ]
                )
                key = f"fp:{fingerprint}"
            order.append(key)
            merged[key] = record
            continue
        merged[key] = _merge_records(merged[key], record)
        if len(serial) >= 8:
            serial_index[serial] = key
    return [merged[key] for key in order]


def _merge_records(current: CertificateRecord, extra: CertificateRecord) -> CertificateRecord:
    names: list[str] = []
    seen: set[str] = set()
    for name in [*current.names, *extra.names]:
        marker = name.lower()
        if marker in seen:
            continue
        seen.add(marker)
        names.append(name)
    issuer = current.issuer_name
    if _issuer_is_placeholder(issuer) and not _issuer_is_placeholder(extra.issuer_name):
        issuer = extra.issuer_name
    common_name = current.common_name or extra.common_name
    serial = current.serial_number or extra.serial_number
    cert_id = current.cert_id or extra.cert_id
    not_before = current.not_before or extra.not_before
    not_after = current.not_after or extra.not_after
    return CertificateRecord(
        cert_id=cert_id,
        common_name=common_name,
        issuer_name=issuer,
        serial_number=serial,
        not_before=not_before,
        not_after=not_after,
        names=names,
    )


def _issuer_is_placeholder(issuer: str) -> bool:
    text = (issuer or "").strip().lower()
    return text in {"", "unknown issuer", "issuer not found"}


def lookup_certificates(
    domain: str,
    *,
    timeout: float = 45.0,
    retries: int = 4,
    limit: int = 2000,
    exclude_expired: bool = False,
    postgres_fallback: bool = True,
    certspotter_fallback: bool = True,
    on_progress: ProgressFn | None = None,
    urlopen: UrlOpen | None = None,
    sleep: SleepFn | None = None,
    postgres_query: PostgresQuery | None = None,
    certspotter_fetch: Callable[..., list[dict[str, Any]]] | None = None,
) -> CtLookup:
    """Search CT logs for `domain` and its subdomains."""
    progress = on_progress or _noop_progress
    opener = urlopen or urllib.request.urlopen
    sleeper = sleep or _sleep_default
    notes: list[str] = []
    rows: list[dict[str, Any]] = []
    failures: list[str] = []

    progress(
        ProgressEvent(phase="ct", message=f"Searching Certificate Transparency logs for {domain}")
    )
    for label, url in crtsh_query_urls(domain, exclude_expired=exclude_expired):
        try:
            found = fetch_json(
                url,
                timeout=timeout,
                retries=retries,
                urlopen=opener,
                sleep=sleeper,
                on_progress=progress,
                label=f"crt.sh JSON for {label}",
            )
            rows.extend(found)
        except CtSourceError as exc:
            failures.append(str(exc))

    if rows:
        if failures:
            notes.append("crt.sh JSON was only partly available: " + "; ".join(failures))
        certificates, truncated = parse_certificate_rows(rows, domain=domain, limit=limit)
        notes.insert(0, f"crt.sh JSON returned {len(rows)} rows before deduplication.")
        progress(
            ProgressEvent(
                phase="ct",
                message=f"Kept {len(certificates)} certificates from crt.sh JSON",
                completed=len(certificates),
                total=len(certificates),
            )
        )
        return CtLookup(
            source="crt.sh JSON",
            certificates=certificates,
            notes=notes,
            truncated=truncated,
        )

    # No rows. A failed request and a literal empty body are the same kind of
    # miss: crt.sh often answers [] when it is too busy to search.
    if not failures:
        failures.append("crt.sh JSON: no rows")
    if postgres_fallback:
        progress(
            ProgressEvent(
                phase="ct",
                message="crt.sh JSON did not return certificates. Trying the Postgres database.",
            )
        )
        try:
            query = postgres_query or query_crtsh_postgres
            progress(
                ProgressEvent(
                    phase="ct",
                    message=f"Querying crt.sh Postgres for {domain}",
                    status="querying",
                )
            )
            pg_rows, pg_elapsed = run_with_ticks(
                lambda: query(
                    domain,
                    limit=limit,
                    exclude_expired=exclude_expired,
                    timeout=timeout,
                ),
                lambda waited: progress(
                    ProgressEvent(
                        phase="ct",
                        message=f"Still waiting on crt.sh Postgres ({format_duration(waited)})",
                        elapsed_s=waited,
                        status="waiting",
                    )
                ),
            )
            # An empty answer after the JSON API failed is not evidence that the
            # domain has no certificates. The query can return nothing when the
            # database is overloaded. Try the next source.
            if not pg_rows:
                failures.append("crt.sh Postgres: no rows")
                progress(
                    ProgressEvent(
                        phase="ct",
                        message=(
                            "crt.sh Postgres returned no rows in "
                            f"{format_duration(pg_elapsed)}. Trying the next source."
                        ),
                        elapsed_s=pg_elapsed,
                        status="result",
                    )
                )
            else:
                certificates, truncated = parse_certificate_rows(
                    pg_rows, domain=domain, limit=limit
                )
                notes.append("crt.sh JSON failed (" + "; ".join(failures) + ").")
                notes.append(
                    f"Used the crt.sh Postgres fallback ({len(pg_rows)} rows in {format_duration(pg_elapsed)})."
                )
                progress(
                    ProgressEvent(
                        phase="ct",
                        message=f"Kept {len(certificates)} certificates from crt.sh Postgres",
                    )
                )
                return CtLookup(
                    source="crt.sh Postgres",
                    certificates=certificates,
                    notes=notes,
                    truncated=truncated,
                )
        except (CtSourceError, OSError, RuntimeError) as exc:
            failures.append(f"crt.sh Postgres: {_brief_error(exc)}")

    if certspotter_fallback:
        progress(
            ProgressEvent(
                phase="ct", message=f"Querying Cert Spotter for {domain}", status="querying"
            )
        )
        try:
            fetch = certspotter_fetch or fetch_certspotter
            payload, spot_elapsed = run_with_ticks(
                lambda: fetch(domain, timeout=timeout, urlopen=opener),
                lambda waited: progress(
                    ProgressEvent(
                        phase="ct",
                        message=f"Still waiting on Cert Spotter ({format_duration(waited)})",
                        elapsed_s=waited,
                        status="waiting",
                    )
                ),
            )
            spot_rows = certspotter_to_rows(payload)
            certificates, truncated = parse_certificate_rows(spot_rows, domain=domain, limit=limit)
            notes.append("crt.sh was unavailable (" + "; ".join(failures) + ").")
            notes.append(
                "Used the Cert Spotter API "
                f"({len(spot_rows)} rows in {format_duration(spot_elapsed)}). "
                "It often lists a smaller, mostly unexpired set."
            )
            progress(
                ProgressEvent(
                    phase="ct",
                    message=f"Kept {len(certificates)} certificates from Cert Spotter",
                )
            )
            return CtLookup(
                source="Cert Spotter",
                certificates=certificates,
                notes=notes,
                truncated=truncated,
            )
        except (CtSourceError, OSError, RuntimeError) as exc:
            failures.append(f"Cert Spotter: {_brief_error(exc)}")

    raise CtLookupError("Could not read Certificate Transparency data. " + " ".join(failures))


def certspotter_to_rows(payload: Any) -> list[dict[str, Any]]:
    """Map Cert Spotter issuances into the same row shape as crt.sh JSON."""
    if not isinstance(payload, list):
        raise CtSourceError("Cert Spotter returned an unexpected document.")
    rows: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        dns_names = item.get("dns_names") or []
        if isinstance(dns_names, str):
            dns_names = [dns_names]
        issuer = item.get("issuer") or {}
        issuer_name = issuer.get("name") if isinstance(issuer, dict) else str(issuer or "")
        rows.append(
            {
                "id": item.get("id"),
                "common_name": dns_names[0] if dns_names else "",
                "issuer_name": issuer_name or "Unknown issuer",
                "serial_number": item.get("serial") or item.get("cert_sha256") or "",
                "not_before": item.get("not_before"),
                "not_after": item.get("not_after"),
                "name_value": "\n".join(str(name) for name in dns_names),
            }
        )
    return rows


def fetch_certspotter(
    domain: str, *, timeout: float, urlopen: UrlOpen | None = None
) -> list[dict[str, Any]]:
    from urllib.parse import urlencode

    opener = urlopen or urllib.request.urlopen
    query = urlencode(
        [
            ("domain", domain),
            ("include_subdomains", "true"),
            ("match_wildcards", "true"),
            ("expand", "dns_names"),
            ("expand", "issuer"),
        ]
    )
    request = urllib.request.Request(
        CERTSPOTTER_URL + "?" + query,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    try:
        with opener(request, timeout=timeout) as response:
            raw = response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CtSourceError(str(getattr(exc, "reason", exc))) from exc
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CtSourceError("Cert Spotter response was not JSON") from exc
    if isinstance(payload, dict) and payload.get("error"):
        raise CtSourceError(str(payload["error"]))
    if not isinstance(payload, list):
        raise CtSourceError("Cert Spotter returned an unexpected document.")
    return payload


def query_crtsh_postgres(
    domain: str,
    *,
    limit: int,
    exclude_expired: bool,
    timeout: float,
) -> list[dict[str, Any]]:
    """Read-only query against crt.sh's public certwatch database.

    The connection pooler rejects `statement_timeout` as a startup parameter,
    so the timeout is applied with SET after connect and may be ignored.
    """
    try:
        import psycopg
    except ImportError as exc:
        raise CtSourceError("psycopg is not installed") from exc

    connect_timeout = max(5, min(int(timeout), 30))
    try:
        connection = psycopg.connect(
            host="crt.sh",
            port=5432,
            user="guest",
            dbname="certwatch",
            sslmode="disable",
            connect_timeout=connect_timeout,
            autocommit=True,
        )
    except Exception as exc:
        raise CtSourceError(f"could not connect ({exc})") from exc

    sql = """
        SELECT c.id::text AS id,
               x509_commonName(c.certificate) AS common_name,
               ca.name AS issuer_name,
               lower(encode(x509_serialNumber(c.certificate), 'hex')) AS serial_number,
               to_char(x509_notBefore(c.certificate), 'YYYY-MM-DD"T"HH24:MI:SS') AS not_before,
               to_char(x509_notAfter(c.certificate), 'YYYY-MM-DD"T"HH24:MI:SS') AS not_after,
               cai.name_value AS name_value
        FROM certificate_and_identities cai
        JOIN certificate c ON c.id = cai.certificate_id
        JOIN ca ON ca.id = c.issuer_ca_id
        WHERE plainto_tsquery('certwatch', %s) @@ identities(cai.certificate)
          AND cai.name_type IN ('2.5.4.3', 'san:dNSName')
          AND (
                lower(cai.name_value) = lower(%s)
             OR lower(cai.name_value) = '*.' || lower(%s)
             OR lower(cai.name_value) LIKE '%%.' || lower(%s)
          )
          AND (%s OR x509_notAfter(c.certificate) >= now() AT TIME ZONE 'UTC')
        LIMIT %s
    """
    include_expired = not exclude_expired
    try:
        try:
            connection.execute("SET statement_timeout = %s", (int(timeout * 1000),))
        except Exception:
            # The pooler sometimes closes the session if SET is rejected. Reconnect
            # without it and let the server's own timeout stand.
            connection.close()
            connection = psycopg.connect(
                host="crt.sh",
                port=5432,
                user="guest",
                dbname="certwatch",
                sslmode="disable",
                connect_timeout=connect_timeout,
                autocommit=True,
            )
        cursor = connection.execute(
            sql,
            (domain, domain, domain, domain, include_expired, limit),
        )
        columns = [desc.name for desc in cursor.description]
        return [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]
    except Exception as exc:
        raise CtSourceError(
            str(exc).strip().splitlines()[0] if str(exc) else "query failed"
        ) from exc
    finally:
        connection.close()
