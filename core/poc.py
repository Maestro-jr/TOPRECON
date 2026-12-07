"""
Safe proof-of-concept prober (read-only, non-destructive).

The single place that turns an approved exploit candidate into evidence that the
finding is real, without causing any harm. It performs at most one read-only
action: an HTTP GET, or a bare TCP connect that is immediately closed. It never
sends a payload, uses a credential, downloads data, or writes anything. Both the
GUI approval queue and the CLI `exploit run` command call this, so the safe
behaviour is defined once.
"""

from __future__ import annotations

import asyncio
import re

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_HOSTPORT_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9.-]+\.[a-z]{2,}):(\d{2,5})", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


async def safe_probe(location: str) -> str:
    """Read-only confirmation that *location* is live. Returns an evidence line."""
    m = _URL_RE.search(location or "")
    if m:
        url = m.group()
        try:
            from transforms.common import http_client
            r = await http_client().get(url, timeout=10.0)
            title = ""
            mt = _TITLE_RE.search(r.text or "")
            if mt:
                title = mt.group(1).strip()[:80]
            return (f"CONFIRMED live, HTTP {r.status_code}"
                    + (f", title '{title}'" if title else ""))
        except Exception as exc:  # noqa: BLE001
            return (f"unreachable ({type(exc).__name__}), "
                    "manual verification needed")
    m = _HOSTPORT_RE.search(location or "")
    if m:
        host, port = m.group(1), int(m.group(2))
        try:
            fut = asyncio.open_connection(host, port)
            _reader, writer = await asyncio.wait_for(fut, timeout=6.0)
            writer.close()
            return f"CONFIRMED reachable, TCP {host}:{port} open"
        except Exception:  # noqa: BLE001
            return f"TCP {host}:{port} not reachable, manual verification needed"
    return "no directly probeable endpoint, confirm manually (read-only)"
