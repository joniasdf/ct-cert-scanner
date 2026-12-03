"""Hybrid post-quantum key exchange probe.

sslyze's elliptic-curve scan does not offer the TLS 1.3 hybrid groups
(X25519MLKEM768 and the other ML-KEM hybrids). This module asks OpenSSL 3.5
or newer to send a ClientHello whose only key-exchange groups are those
hybrids, via ``s_client -tls1_3 -groups``. If the server completes the
handshake, the negotiated group is the result. A handshake alert means the
server would not do a post-quantum key exchange.

The certificate is still classical (RSA or ECDSA). "PQC ready" here means
key exchange only.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any

_HYBRID = re.compile(r"(MLKEM|KYBER)", re.IGNORECASE)
_PURE_KEM = re.compile(r"^(MLKEM|KYBER)\d+$", re.IGNORECASE)
_NEGOTIATED = re.compile(r"Negotiated TLS1\.3 group:\s*(\S+)")
_METHOD = "openssl s_client -tls1_3 -groups"

_openssl_cache: dict[str, list[str]] = {}


def is_hybrid_group(name: str) -> bool:
    """True for hybrid groups such as X25519MLKEM768, not pure ML-KEM."""
    if not name or not _HYBRID.search(name):
        return False
    return _PURE_KEM.match(name) is None


def pqc_label(result: dict[str, Any] | None) -> str:
    if not result or result.get("supported") is None:
        return "not tested"
    if result.get("supported"):
        return str(result.get("group") or "hybrid")
    return "classical only"


def find_pqc_openssl() -> str | None:
    """Return an OpenSSL 3.5+ binary that knows at least one hybrid group."""
    candidates: list[str] = []
    configured = os.environ.get("CT_CERT_SCANNER_OPENSSL")
    if configured:
        candidates.append(configured)
    found = shutil.which("openssl")
    if found:
        candidates.append(found)
    seen: set[str] = set()
    for path in candidates:
        if not path or path in seen:
            continue
        seen.add(path)
        if hybrid_groups(path):
            return path
    return None


def hybrid_groups(openssl: str) -> list[str]:
    cached = _openssl_cache.get(openssl)
    if cached is not None:
        return cached
    groups: list[str] = []
    try:
        completed = subprocess.run(
            [openssl, "list", "-tls-groups"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        _openssl_cache[openssl] = []
        return []
    for token in re.split(r"[\s:]+", completed.stdout or ""):
        if is_hybrid_group(token):
            groups.append(token)
    _openssl_cache[openssl] = groups
    return groups


def parse_s_client_output(text: str) -> dict[str, Any]:
    """Interpret ``s_client -brief`` output. Does not decide the method string."""
    negotiated = _NEGOTIATED.search(text or "")
    if negotiated and is_hybrid_group(negotiated.group(1)):
        group = negotiated.group(1)
        return {
            "supported": True,
            "group": group,
            "detail": (
                f"Negotiated hybrid post-quantum key exchange {group}. "
                "The certificate is still classical (RSA or ECDSA); this is key exchange only."
            ),
        }
    lowered = (text or "").lower()
    if (
        "handshake failure" in lowered
        or "alert number 40" in lowered
        or "no protocols available" in lowered
    ):
        return {
            "supported": False,
            "group": None,
            "detail": (
                "The server rejected a TLS 1.3 ClientHello that offered only hybrid "
                "post-quantum groups. Key exchange stays classical. "
                "The certificate is classical either way."
            ),
        }
    if negotiated:
        return {
            "supported": False,
            "group": negotiated.group(1),
            "detail": (
                f"The handshake negotiated {negotiated.group(1)}, which is not a hybrid "
                "post-quantum group. The certificate is classical either way."
            ),
        }
    return {
        "supported": None,
        "group": None,
        "detail": "OpenSSL did not report a negotiated group.",
    }


def probe_pqc(hostname: str, port: int, timeout: float = 12) -> dict[str, Any]:
    """Offer only hybrid groups. Success means the server negotiated one of them."""
    openssl = find_pqc_openssl()
    groups = hybrid_groups(openssl) if openssl else []
    base = {"offered": groups, "method": _METHOD}
    if not openssl or not groups:
        return {
            **base,
            "supported": None,
            "group": None,
            "detail": (
                "No OpenSSL 3.5 or newer with hybrid groups (X25519MLKEM768 and similar) "
                "was found. Set CT_CERT_SCANNER_OPENSSL to that openssl binary. "
                "PQC here would mean key exchange only; certificates stay classical."
            ),
        }
    command = [
        openssl,
        "s_client",
        "-connect",
        f"{hostname}:{port}",
        "-servername",
        hostname,
        "-tls1_3",
        "-groups",
        ":".join(groups),
        "-brief",
    ]
    try:
        completed = subprocess.run(
            command,
            input=b"\n",
            capture_output=True,
            timeout=max(3, timeout),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            **base,
            "supported": None,
            "group": None,
            "detail": f"The hybrid-group handshake to {hostname} timed out.",
        }
    except OSError as exc:
        return {
            **base,
            "supported": None,
            "group": None,
            "detail": f"Could not run OpenSSL ({exc}).",
        }
    text = (
        (completed.stdout or b"").decode("utf-8", "replace")
        + "\n"
        + (completed.stderr or b"").decode("utf-8", "replace")
    )
    parsed = parse_s_client_output(text)
    if parsed["supported"] is None and completed.returncode != 0:
        parsed = {
            "supported": False,
            "group": None,
            "detail": (
                "The server did not complete a handshake limited to hybrid "
                "post-quantum groups. Key exchange stays classical. "
                "The certificate is classical either way."
            ),
        }
    return {**base, **parsed}
