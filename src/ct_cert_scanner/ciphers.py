"""Classify cipher suites that should not still be negotiated."""

from __future__ import annotations

import re

_EXPORT = re.compile(r"EXPORT|EXP-|_EXPORT")
_DES = re.compile(r"(^|[^A-Z0-9])DES([^A-Z0-9]|$)")


def weak_cipher_reason(
    name: str,
    *,
    openssl_name: str = "",
    key_size: int | None = None,
    is_anonymous: bool = False,
) -> str | None:
    """Return a short reason when a suite is weak, otherwise None.

    Names are matched against both the RFC name and the OpenSSL name so a
    suite is flagged whichever form sslyze reports.
    """
    blob = f"{name} {openssl_name}".upper()
    if is_anonymous or "ANON" in blob or "ADH-" in blob or "AECDH" in blob:
        return "anonymous key exchange"
    if _EXPORT.search(blob):
        return "export-grade"
    if "NULL" in blob:
        return "null encryption"
    if "RC4" in blob or "RC2" in blob:
        return "RC4/RC2"
    if "3DES" in blob or "DES-CBC3" in blob or "EDE3" in blob:
        return "3DES"
    if _DES.search(blob) or "DES-CBC" in blob:
        return "DES"
    if "IDEA" in blob or "SEED" in blob or "KRB5" in blob:
        return "legacy algorithm"
    if "MD5" in blob:
        return "MD5"
    if key_size is not None and 0 < key_size < 128:
        return f"{key_size}-bit key"
    return None
