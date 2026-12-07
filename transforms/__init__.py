"""
Transform registry assembly.

``build_registry()`` instantiates and registers every transform. Adding a tool
is a one-line append here, the engine auto-discovers which entity types it
consumes and wires the pivot graph accordingly.
"""

from __future__ import annotations

from core.transforms import TransformRegistry


def build_registry() -> TransformRegistry:
    reg = TransformRegistry()

    # --- Domain & DNS intelligence ---
    from .whois_tool import WhoisTransform
    from .dns_tool import DnsTransform
    reg.register(WhoisTransform())
    reg.register(DnsTransform())

    # --- Subdomain enumeration ---
    from .subfinder_tool import SubfinderTransform
    reg.register(SubfinderTransform())

    # --- Certificate intelligence ---
    from .crtsh_tool import CrtShTransform
    reg.register(CrtShTransform())

    # --- Host / service / port discovery ---
    from .shodan_tool import ShodanTransform
    reg.register(ShodanTransform())

    # --- Google dorks (opt-in, passive) ---
    from .dork_tool import GoogleDorkTransform
    reg.register(GoogleDorkTransform())

    # --- App recon (mobile + desktop static analysis; pivots into recon) ---
    from .app_tools import MobileAppTransform, DesktopAppTransform
    reg.register(MobileAppTransform())
    reg.register(DesktopAppTransform())

    # --- Web-app depth (crawl / content / params / XSS) ---
    from .webapp_tools import (KatanaTransform, FfufTransform, ArjunTransform,
                               DalfoxTransform)
    reg.register(KatanaTransform())
    reg.register(FfufTransform())
    reg.register(ArjunTransform())
    reg.register(DalfoxTransform())

    # --- Vulnerability intelligence (CVE correlation + Nuclei + testssl) ---
    from .vuln_tools import CveMatchTransform, NucleiTransform, TestSslTransform
    reg.register(CveMatchTransform())
    reg.register(NucleiTransform())
    reg.register(TestSslTransform())

    # --- Finding validation (safe confidence classification) ---
    from .validate_tools import ValidationTransform
    reg.register(ValidationTransform())

    # --- Remaining modules (registered as they are wired in) ---
    try:
        from . import extra_modules
        extra_modules.register_all(reg)
    except Exception:  # noqa: BLE001, extras are additive, never fatal
        pass

    return reg
