"""Report records shared by the CLI, the web UI, and the PDF."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime
from typing import Any

from ct_cert_scanner.formatting import (
    attention,
    days_remaining,
    isoformat,
    parse_timestamp,
    utcnow,
    validity,
)


def default_connect_jitter() -> str:
    """Re-export so callers can read the environment next to the other defaults."""
    from ct_cert_scanner.pace import default_connect_jitter as _default

    return _default()


def default_per_ip_concurrency() -> int:
    from ct_cert_scanner.pace import default_per_ip_concurrency as _default

    return _default()


def default_probe_jitter() -> str:
    from ct_cert_scanner.pace import default_probe_jitter as _default

    return _default()


def default_host_deadline() -> int:
    from ct_cert_scanner.pace import default_host_deadline as _default

    return _default()


def default_scan_deadline() -> int:
    from ct_cert_scanner.pace import default_scan_deadline as _default

    return _default()


def default_connect_failures() -> int:
    from ct_cert_scanner.pace import default_connect_failures as _default

    return _default()


def default_host_timeout() -> int:
    """Seconds one host may take. ``CT_CERT_SCANNER_HOST_TIMEOUT`` overrides 120."""
    raw = os.environ.get("CT_CERT_SCANNER_HOST_TIMEOUT", "").strip()
    if not raw:
        return 120
    try:
        return int(raw)
    except ValueError:
        return 120


def _jsonable(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {key: _jsonable(item) for key, item in asdict(value).items()}
    if isinstance(value, datetime):
        return isoformat(value)
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


@dataclass
class ScanOptions:
    domain: str
    port: int = 443
    max_hosts: int = 25
    ct_timeout: float = 45.0
    ct_retries: int = 4
    ct_limit: int = 2000
    exclude_expired: bool = False
    postgres_fallback: bool = True
    certspotter_fallback: bool = True
    concurrency: int = 6
    per_server_connections: int = 4
    network_timeout: int = 8
    network_retries: int = 0
    host_timeout: int = field(default_factory=default_host_timeout)
    connect_jitter: str = field(default_factory=default_connect_jitter)
    probe_jitter: str = field(default_factory=default_probe_jitter)
    per_ip_concurrency: int = field(default_factory=default_per_ip_concurrency)
    host_deadline: int = field(default_factory=default_host_deadline)
    scan_deadline: int = field(default_factory=default_scan_deadline)
    connect_failures: int = field(default_factory=default_connect_failures)
    deadline_at: float | None = None
    full: bool = False
    ct_only: bool = False
    expiry_days: int = 30

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("deadline_at", None)
        return data


def validate_options(options: ScanOptions) -> ScanOptions:
    """Reject settings that would hang a scan or smash a log source."""
    from ct_cert_scanner.domain import DomainError

    if not 1 <= options.port <= 65535:
        raise DomainError("Port must be between 1 and 65535.")
    if not 1 <= options.max_hosts <= 200:
        raise DomainError("Host cap must be between 1 and 200.")
    if options.ct_timeout < 5 or options.ct_timeout > 180:
        raise DomainError("CT timeout must be between 5 and 180 seconds.")
    if not 1 <= options.ct_retries <= 6:
        raise DomainError("CT retries must be between 1 and 6.")
    if not 1 <= options.ct_limit <= 5000:
        raise DomainError("CT result cap must be between 1 and 5000.")
    if not 1 <= options.concurrency <= 20:
        raise DomainError("Concurrency must be between 1 and 20.")
    if not 1 <= options.per_server_connections <= 10:
        raise DomainError("Connections per server must be between 1 and 10.")
    if not 2 <= options.network_timeout <= 60:
        raise DomainError("Network timeout must be between 2 and 60 seconds.")
    if not 0 <= options.network_retries <= 5:
        raise DomainError("Network retries must be between 0 and 5.")
    if not 10 <= options.host_timeout <= 600:
        raise DomainError("Host timeout must be between 10 and 600 seconds.")
    if not 30 <= options.host_deadline <= 7200:
        raise DomainError("Host deadline must be between 30 and 7200 seconds.")
    if not 60 <= options.scan_deadline <= 21600:
        raise DomainError("Scan deadline must be between 60 and 21600 seconds.")
    if not 1 <= options.connect_failures <= 20:
        raise DomainError("Consecutive connection timeouts must be between 1 and 20.")
    if not 1 <= options.per_ip_concurrency <= 20:
        raise DomainError("Per-address connection limit must be between 1 and 20.")
    try:
        from ct_cert_scanner.pace import parse_jitter

        parse_jitter(options.connect_jitter)
        parse_jitter(options.probe_jitter)
    except ValueError as exc:
        raise DomainError(str(exc)) from exc
    if not 1 <= options.expiry_days <= 365:
        raise DomainError("Expiry window must be between 1 and 365 days.")
    return options


@dataclass
class CertificateRecord:
    cert_id: str | None
    common_name: str
    issuer_name: str
    serial_number: str
    not_before: datetime | None
    not_after: datetime | None
    names: list[str]

    def view(self, now: datetime, expiry_days: int) -> dict[str, Any]:
        from ct_cert_scanner.formatting import issuer_cn

        status = validity(self.not_before, self.not_after, now)
        remaining = days_remaining(self.not_after, now)
        return {
            "cert_id": self.cert_id,
            "common_name": self.common_name,
            "issuer_name": self.issuer_name,
            "issuer_cn": issuer_cn(self.issuer_name) or self.issuer_name or "Unknown issuer",
            "serial_number": self.serial_number,
            "not_before": isoformat(self.not_before),
            "not_after": isoformat(self.not_after),
            "names": list(self.names),
            "status": status,
            "days_remaining": remaining,
            "attention": attention(status, remaining, expiry_days),
        }


@dataclass
class CertificateObservation:
    subject: str
    common_name: str
    issuer: str
    serial: str
    not_before: datetime | None
    not_after: datetime | None
    dns_names: list[str]
    key: str
    signature_algorithm: str
    hostname_match: bool
    trusted: bool
    trust_stores: list[str]
    validation_error: str | None
    sha1_in_chain: bool | None
    legacy_symantec: bool | None
    chain_order_valid: bool | None
    sct_count: int | None
    ocsp_stapled: bool
    ev: bool
    must_staple: bool

    def view(self, now: datetime, expiry_days: int) -> dict[str, Any]:
        from ct_cert_scanner.formatting import issuer_cn

        data = _jsonable(self)
        status = validity(self.not_before, self.not_after, now)
        remaining = days_remaining(self.not_after, now)
        data["status"] = status
        data["days_remaining"] = remaining
        data["attention"] = attention(status, remaining, expiry_days)
        data["issuer_cn"] = issuer_cn(self.issuer) or self.issuer or "Unknown issuer"
        return data


@dataclass
class ProtocolObservation:
    version: str
    supported: bool | None
    suites: list[str] = field(default_factory=list)
    weak: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class CheckObservation:
    heartbleed: bool | None = None
    robot: str | None = None
    ccs_injection: bool | None = None
    compression: bool | None = None
    secure_renegotiation: bool | None = None
    client_renegotiation_dos: bool | None = None
    fallback_scsv: bool | None = None
    ems: bool | None = None
    early_data: bool | None = None
    hsts_present: bool | None = None
    hsts_max_age: int | None = None
    hsts_include_subdomains: bool | None = None
    hsts_preload: bool | None = None
    http_error: str | None = None
    curves: list[str] = field(default_factory=list)
    session_resumption: str | None = None

    def summary_lines(self) -> dict[str, str]:
        def flag(value: bool | None, yes: str, no: str, unknown: str = "not checked") -> str:
            if value is None:
                return unknown
            return yes if value else no

        robot_labels = {
            "VULNERABLE_STRONG_ORACLE": "vulnerable (strong oracle)",
            "VULNERABLE_WEAK_ORACLE": "vulnerable (weak oracle)",
            "NOT_VULNERABLE_NO_ORACLE": "not vulnerable",
            "NOT_VULNERABLE_RSA_NOT_SUPPORTED": "not vulnerable (no RSA)",
            "UNKNOWN_INCONSISTENT_RESULTS": "inconclusive",
        }
        robot = robot_labels.get(self.robot or "", self.robot or "not checked")
        hsts = "not checked"
        if self.http_error:
            hsts = "no HTTP response"
        elif self.hsts_present is True:
            bits = []
            if self.hsts_max_age is not None:
                bits.append(f"max-age={self.hsts_max_age}")
            if self.hsts_include_subdomains:
                bits.append("includeSubDomains")
            if self.hsts_preload:
                bits.append("preload")
            hsts = "; ".join(bits) if bits else "present"
        elif self.hsts_present is False:
            hsts = "not set"
        return {
            "heartbleed": flag(self.heartbleed, "vulnerable", "not vulnerable"),
            "robot": robot,
            "ccs_injection": flag(self.ccs_injection, "vulnerable", "not vulnerable"),
            "compression": flag(self.compression, "supported (CRIME)", "not supported"),
            "renegotiation": flag(self.secure_renegotiation, "secure", "insecure renegotiation"),
            "client_renegotiation": flag(
                self.client_renegotiation_dos, "accepted (DoS risk)", "rejected"
            ),
            "fallback_scsv": flag(self.fallback_scsv, "supported", "not supported"),
            "extended_master_secret": flag(self.ems, "supported", "not supported"),
            "early_data": flag(self.early_data, "accepted", "not accepted"),
            "hsts": hsts,
        }


@dataclass
class HostObservation:
    hostname: str
    port: int
    status: str
    error: str | None = None
    ip_address: str | None = None
    certificate: CertificateObservation | None = None
    protocols: list[ProtocolObservation] = field(default_factory=list)
    checks: CheckObservation = field(default_factory=CheckObservation)
    command_errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    pqc: dict[str, Any] | None = None


@dataclass
class Finding:
    severity: str
    code: str
    title: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class NameNote:
    name: str
    kind: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class HostReport:
    hostname: str
    port: int
    status: str
    grade: str
    error: str | None
    ip_address: str | None
    findings: list[Finding]
    certificate: dict[str, Any] | None
    protocols: list[dict[str, Any]]
    checks: dict[str, str]
    command_errors: list[str]
    pqc: dict[str, Any] | None = None
    skipped: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "port": self.port,
            "status": self.status,
            "grade": self.grade,
            "error": self.error,
            "ip_address": self.ip_address,
            "findings": [item.to_dict() for item in self.findings],
            "certificate": self.certificate,
            "protocols": self.protocols,
            "checks": self.checks,
            "command_errors": list(self.command_errors),
            "pqc": self.pqc,
            "skipped": list(self.skipped),
        }


@dataclass
class ProgressEvent:
    phase: str
    message: str
    completed: int = 0
    total: int = 0
    hostname: str | None = None
    status: str | None = None
    detail: str | None = None
    ip: str | None = None
    elapsed_s: float | None = None
    eta_s: float | None = None
    hosts_done: int | None = None
    hosts_total: int | None = None
    quiet: bool = False
    result: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        from ct_cert_scanner.formatting import utcnow

        payload: dict[str, Any] = {
            "ts": isoformat(utcnow()),
            "phase": self.phase,
            "message": self.message,
            "completed": self.completed,
            "total": self.total,
            "hostname": self.hostname,
            "status": self.status,
            "detail": self.detail,
            "ip": self.ip,
            "elapsed_s": None if self.elapsed_s is None else round(self.elapsed_s, 1),
            "eta_s": None if self.eta_s is None else round(self.eta_s, 1),
            "hosts_done": self.hosts_done,
            "hosts_total": self.hosts_total,
            "quiet": self.quiet,
            "result": self.result,
        }
        return payload


SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
GRADE_ORDER = ("F", "D", "C", "B", "A", "N/A")


@dataclass
class Assessment:
    domain: str
    started_at: datetime
    finished_at: datetime
    ct_source: str
    ct_notes: list[str]
    certificates: list[CertificateRecord]
    names: list[NameNote]
    hosts: list[HostReport]
    expiry_days: int
    options: dict[str, Any]
    ct_truncated: bool = False

    def certificate_views(self) -> list[dict[str, Any]]:
        views = [cert.view(self.finished_at, self.expiry_days) for cert in self.certificates]
        rank = {"expired": 0, "expiring": 1, "not_yet_valid": 2, "valid": 3, "unknown": 4}
        views.sort(
            key=lambda item: (
                rank.get(item["attention"], 9),
                item["not_after"] or "9999",
                item["issuer_cn"],
            )
        )
        return views

    def finding_rows(self) -> list[dict[str, str]]:
        rows: list[dict[str, str]] = []
        for host in self.hosts:
            for finding in host.findings:
                if finding.severity == "info":
                    continue
                rows.append(
                    {
                        "hostname": host.hostname,
                        "severity": finding.severity,
                        "code": finding.code,
                        "title": finding.title,
                        "detail": finding.detail,
                    }
                )
        rows.sort(key=lambda item: (SEVERITY_ORDER.index(item["severity"]), item["hostname"]))
        return rows

    def summary(self) -> dict[str, Any]:
        views = self.certificate_views()
        counts = {status: 0 for status in ("valid", "expired", "not_yet_valid", "unknown")}
        attention_counts = {
            key: 0 for key in ("valid", "expired", "expiring", "not_yet_valid", "unknown")
        }
        issuers: set[str] = set()
        for item in views:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
            attention_counts[item["attention"]] = attention_counts.get(item["attention"], 0) + 1
            if item["issuer_cn"]:
                issuers.add(item["issuer_cn"])
        finding_counts = {severity: 0 for severity in SEVERITY_ORDER}
        for row in self.finding_rows():
            finding_counts[row["severity"]] += 1
        scanned = [host for host in self.hosts if host.status in {"scanned", "partial"}]
        failed = [
            host for host in self.hosts if host.status not in {"scanned", "partial", "dns_failure"}
        ]
        grades = [host.grade for host in scanned if host.grade != "N/A"]
        overall = "N/A"
        for grade in GRADE_ORDER:
            if grade in grades:
                overall = grade
                break
        expiring_leaves = 0
        expired_leaves = 0
        for host in scanned:
            cert = host.certificate or {}
            if cert.get("attention") == "expiring":
                expiring_leaves += 1
            if cert.get("attention") == "expired":
                expired_leaves += 1
        return {
            "overall_grade": overall,
            "certificate_count": len(views),
            "certificates_valid": counts.get("valid", 0),
            "certificates_expired": counts.get("expired", 0),
            "certificates_not_yet_valid": counts.get("not_yet_valid", 0),
            "certificates_expiring": attention_counts.get("expiring", 0),
            "issuer_count": len(issuers),
            "hosts_scheduled": len(self.hosts),
            "hosts_scanned": len(scanned),
            "hosts_partial": sum(1 for host in self.hosts if host.status == "partial"),
            "hosts_unresolved": sum(1 for host in self.hosts if host.status == "dns_failure"),
            "hosts_failed": len(failed),
            "expired_leaves": expired_leaves,
            "expiring_leaves": expiring_leaves,
            "findings": finding_counts,
            "wildcard_count": sum(1 for note in self.names if note.kind == "wildcard"),
            "ignored_count": sum(1 for note in self.names if note.kind == "ignored"),
            "capped_count": sum(1 for note in self.names if note.kind == "capped"),
            "pqc_ready": sum(1 for host in scanned if (host.pqc or {}).get("supported") is True),
            "pqc_classical": sum(
                1 for host in scanned if (host.pqc or {}).get("supported") is False
            ),
            "pqc_untested": sum(
                1
                for host in scanned
                if host.pqc is None or (host.pqc or {}).get("supported") is None
            ),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "tool": "ct-cert-scanner",
            "domain": self.domain,
            "started_at": isoformat(self.started_at),
            "finished_at": isoformat(self.finished_at),
            "ct_source": self.ct_source,
            "ct_notes": list(self.ct_notes),
            "ct_truncated": self.ct_truncated,
            "expiry_days": self.expiry_days,
            "options": dict(self.options),
            "summary": self.summary(),
            "findings": self.finding_rows(),
            "names": [note.to_dict() for note in self.names],
            "hosts": [host.to_dict() for host in self.hosts],
            "certificates": self.certificate_views(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Assessment:
        """Rebuild an assessment from the JSON report stored with a scan."""
        certificates = [
            CertificateRecord(
                cert_id=item.get("cert_id"),
                common_name=item.get("common_name") or "",
                issuer_name=item.get("issuer_name") or item.get("issuer_cn") or "",
                serial_number=item.get("serial_number") or "",
                not_before=parse_timestamp(item.get("not_before")),
                not_after=parse_timestamp(item.get("not_after")),
                names=list(item.get("names") or []),
            )
            for item in data.get("certificates") or []
        ]
        hosts = [
            HostReport(
                hostname=item.get("hostname") or "",
                port=int(item.get("port") or 443),
                status=item.get("status") or "scanned",
                grade=item.get("grade") or "N/A",
                error=item.get("error"),
                ip_address=item.get("ip_address"),
                findings=[
                    Finding(
                        severity=finding.get("severity") or "info",
                        code=finding.get("code") or "",
                        title=finding.get("title") or "",
                        detail=finding.get("detail") or "",
                    )
                    for finding in item.get("findings") or []
                ],
                certificate=item.get("certificate"),
                protocols=list(item.get("protocols") or []),
                checks=dict(item.get("checks") or {}),
                command_errors=list(item.get("command_errors") or []),
                pqc=item.get("pqc") if isinstance(item.get("pqc"), dict) else None,
                skipped=list(item.get("skipped") or []),
            )
            for item in data.get("hosts") or []
        ]
        names = [
            NameNote(
                name=item.get("name") or "",
                kind=item.get("kind") or "ignored",
                detail=item.get("detail") or "",
            )
            for item in data.get("names") or []
        ]
        started = parse_timestamp(data.get("started_at")) or utcnow()
        finished = parse_timestamp(data.get("finished_at")) or started
        return cls(
            domain=data.get("domain") or "",
            started_at=started,
            finished_at=finished,
            ct_source=data.get("ct_source") or "",
            ct_notes=list(data.get("ct_notes") or []),
            certificates=certificates,
            names=names,
            hosts=hosts,
            expiry_days=int(data.get("expiry_days") or 30),
            options=dict(data.get("options") or {}),
            ct_truncated=bool(data.get("ct_truncated")),
        )
