"""How a URL may be shown in logs, alerts and the page: never with credentials or query values."""

from __future__ import annotations

from urllib.parse import urlencode, urlsplit

HIDDEN = "(hidden)"


def redact_url(url: str) -> str:
    """Return ``url`` without user, password, fragment or query values.

    Query keys stay and their values become ``***``.

    Anything that does not parse as scheme://host is shown as ``(hidden)``: a URL that cannot
    be read safely is not shown at all.
    """
    parts = urlsplit(url)
    try:
        host, port = parts.hostname, parts.port
    except ValueError:
        return HIDDEN
    if not parts.scheme or not host:
        return HIDDEN
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    shown = f"{parts.scheme.lower()}://{netloc}{parts.path}"
    if parts.query:
        # A part without "=" may be a bare token (?abc123): it is hidden whole.
        shown += "?" + "&".join(
            urlencode([(piece.partition("=")[0], "***")], safe="*") if "=" in piece else "***"
            for piece in parts.query.split("&")
        )
    return shown
