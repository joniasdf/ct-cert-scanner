"""Public URL prefix for the web UI.

The same setting covers both ways a reverse proxy can mount the app:

* The proxy strips the prefix (Caddy ``handle_path``) and the app sees ``/``.
  Generated links still have to start with the prefix, because the browser does.
* The proxy forwards the prefix (Caddy ``handle``) and the app sees ``/certs/...``.
  Those requests are routed by removing the prefix first.

``--base-path`` and ``CT_CERT_SCANNER_BASE_PATH`` set the prefix for the
process. When neither is set, a per-request ``X-Forwarded-Prefix`` header or
the ASGI ``root_path`` is used, so a proxy can declare the prefix itself.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping

ENV_NAME = "CT_CERT_SCANNER_BASE_PATH"
_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")


class BasePathError(ValueError):
    """The configured URL prefix is not a safe path."""


def normalize_base_path(value: str | None) -> str:
    """Return ``''`` for the site root, or a prefix such as ``/certs``."""
    if value is None:
        return ""
    text = str(value).strip()
    if not text or text == "/":
        return ""
    if "://" in text or any(char in text for char in "?#\\"):
        raise BasePathError(f"{value!r} is not a URL path prefix.")
    if not text.startswith("/"):
        text = "/" + text
    text = text.rstrip("/")
    parts = text.split("/")[1:]
    if not parts or any(
        part == "" or part in {".", ".."} or not _SEGMENT.fullmatch(part) for part in parts
    ):
        raise BasePathError(f"{value!r} is not a URL path prefix. Use a path such as /certs.")
    return "/" + "/".join(parts)


def configured_base_path(
    cli_value: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """CLI flag wins, then the environment variable, then the site root."""
    source = os.environ if environ is None else environ
    if cli_value is not None:
        return normalize_base_path(cli_value)
    if ENV_NAME in source:
        return normalize_base_path(source.get(ENV_NAME))
    return ""


def resolve_base_path(
    configured: str,
    *,
    forwarded_prefix: str | None = None,
    root_path: str | None = None,
) -> str:
    """Prefix to advertise and, when the request still contains it, to strip."""
    if configured:
        return configured
    for candidate in (forwarded_prefix, root_path):
        if not candidate:
            continue
        first = candidate.split(",")[0].strip()
        try:
            return normalize_base_path(first)
        except BasePathError:
            continue
    return ""


def join_base(base: str, path: str) -> str:
    """Join a prefix with an application path. ``'' + '/scans/1'`` stays ``/scans/1``."""
    if not path.startswith("/"):
        path = "/" + path
    if not base:
        return path
    return base.rstrip("/") + path


def header_value(scope: dict, name: str) -> str:
    target = name.lower().encode("latin-1")
    for key, value in scope.get("headers") or ():
        if key.lower() == target:
            return value.decode("latin-1")
    return ""


class BasePathMiddleware:
    """Strip a configured prefix when the proxy left it on, and record it for links."""

    def __init__(self, app, base_path: str = ""):
        self.app = app
        self.base_path = base_path

    async def __call__(self, scope, receive, send):
        if scope.get("type") not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        scope = dict(scope)
        prefix = resolve_base_path(
            self.base_path,
            forwarded_prefix=header_value(scope, "x-forwarded-prefix"),
            root_path=scope.get("root_path") or "",
        )
        # Starlette only removes root_path when it is a prefix of path, and
        # mounted static files depend on that. Put the prefix back when a
        # proxy already removed it, and leave it in place when the proxy did not.
        path = scope.get("path") or "/"
        if prefix:
            if path == prefix or path.startswith(prefix + "/"):
                external = prefix + "/" if path == prefix else path
            elif path == "/":
                external = prefix + "/"
            else:
                external = prefix + path
            scope["path"] = external
            scope["raw_path"] = external.encode("utf-8")
            scope["root_path"] = prefix
        scope["ct_base_path"] = prefix
        await self.app(scope, receive, send)
