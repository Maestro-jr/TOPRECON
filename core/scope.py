"""
Scope + domain helpers (pure, no I/O) plus the dynamic authorized-scope
registry.

Recon pivots must stay within the authorized org. In domain mode the scope is
the seed apex. In app mode there is no single seed domain, the authorised
scope is the set of first-party apexes the app reveals (or the ones the operator
declared at the gate). Both are expressed as a single process-wide apex set that
:func:`in_scope` consults, so every existing transform's scope check keeps
working unchanged while the engine/app-recon layer decides what "in scope" means.
"""

from __future__ import annotations

import ipaddress
import re
import threading

_MULTI_SUFFIX = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.za", "com.br", "com.cn", "com.mx", "co.jp", "co.in",
    "co.kr", "com.sg", "com.tr", "com.ng", "org.ng", "gov.ng", "edu.ng",
}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$")

_scope: set[str] = set()
_lock = threading.Lock()


# -- domain helpers ---------------------------------------------------------
def is_valid_domain(value: str) -> bool:
    v = (value or "").strip().rstrip(".").lower()
    if v.startswith("*."):
        v = v[2:]
    return bool(_DOMAIN_RE.match(v))


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def clean_host(value: str) -> str:
    return (value or "").strip().rstrip(".").lower().lstrip("*.").strip()


def apex_domain(host: str) -> str:
    """Registrable apex for *host* (e.g. api.foo.co.uk -> foo.co.uk)."""
    h = clean_host(host)
    labels = h.split(".")
    if len(labels) <= 2:
        return h
    last2 = ".".join(labels[-2:])
    last3 = ".".join(labels[-3:])
    if last2 in _MULTI_SUFFIX and len(labels) >= 3:
        return last3
    return last2


# -- dynamic scope registry -------------------------------------------------
def set_scope(apexes) -> None:
    """Replace the authorized scope with *apexes* (start of a scan)."""
    global _scope
    with _lock:
        _scope = {clean_host(a) for a in (apexes or []) if a}


def add_scope(apex: str) -> None:
    """Add one apex to the authorized scope (e.g. an app's first-party domain)."""
    a = clean_host(apex)
    if a:
        with _lock:
            _scope.add(a)


def scope_apexes() -> set:
    with _lock:
        return set(_scope)


def in_scope(host: str, seed_apex: str = "") -> bool:
    """True if *host* falls under any authorized apex.

    The registry is the source of truth; ``seed_apex`` (passed by legacy call
    sites) is folded in as an extra apex. With no scope declared at all it is
    permissive (returns True), the app-recon layer relies on that plus its own
    first-party filtering.
    """
    h = clean_host(host)
    if not h:
        return False
    with _lock:
        apexes = set(_scope)
    sa = clean_host(seed_apex)
    if sa:
        apexes.add(sa)
    if not apexes:
        return True
    return any(h == a or h.endswith("." + a) for a in apexes)
