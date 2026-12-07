"""
Shared helpers for transforms: a pooled async HTTP client and a subprocess
runner. Domain validation + org-scope enforcement live in :mod:`core.scope`
(pure, no I/O) and are re-exported here so existing ``from .common import ...``
call sites keep working unchanged.
"""

from __future__ import annotations

import asyncio
from typing import Optional

import httpx

# Pure helpers + the dynamic scope registry (re-exported for compatibility).
from core.scope import (apex_domain, clean_host, is_ip, is_valid_domain,  # noqa: F401
                        in_scope, set_scope, add_scope, scope_apexes)

__all__ = ["apex_domain", "clean_host", "is_ip", "is_valid_domain", "in_scope",
           "set_scope", "add_scope", "scope_apexes", "http_client", "close_http",
           "run_proc", "USER_AGENT"]

USER_AGENT = "TOP-RECON/1.0 (authorized attack-surface recon)"

_shared_client: Optional[httpx.AsyncClient] = None


def http_client() -> httpx.AsyncClient:
    """One pooled keep-alive async client, reused across all transforms."""
    global _shared_client
    if _shared_client is None or _shared_client.is_closed:
        _shared_client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=httpx.Timeout(20.0, connect=10.0),
            follow_redirects=True,
            limits=httpx.Limits(max_connections=40, max_keepalive_connections=20),
            trust_env=False,
        )
    return _shared_client


async def close_http() -> None:
    global _shared_client
    if _shared_client is not None and not _shared_client.is_closed:
        await _shared_client.aclose()
    _shared_client = None


async def run_proc(*args: str, timeout: float = 120.0) -> str:
    """Run an external binary and return stdout ("" on any failure/timeout)."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return out.decode("utf-8", "replace")
    except (asyncio.TimeoutError, FileNotFoundError, OSError):
        return ""
