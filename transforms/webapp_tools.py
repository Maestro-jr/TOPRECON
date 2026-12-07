"""
Web-application depth transforms, crawl, content & parameter discovery, and a
targeted XSS check. All ACTIVE (they touch the target) and binary-gated, so they
only run when active scanning is authorised and the tool is on PATH.

Pipeline (auto-pivoted by the engine):

    URL / Subdomain ──katana──▶ Endpoint (crawled)
                    ──ffuf────▶ Endpoint (content-discovered)
    URL / Endpoint  ──arjun───▶ Endpoint (?params=...)   <- param-bearing URL
    URL / Endpoint  ──dalfox──▶ Vulnerability (reflected XSS)

Every Endpoint produced here is itself consumed by Nuclei (its input types
include Endpoint), so crawl/brute/param results flow straight into templated
vulnerability scanning, richer coverage with no manual step. Result volumes are
capped so a broad crawl can't explode the graph.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile

from core.entities import Entity, EntityType
from core.transforms import Emit, ModuleStatus, Transform, TransformContext
from .common import clean_host, run_proc

_EP = EntityType.ENDPOINT
_VULN = EntityType.VULNERABILITY
_CAT = "Web App Testing"

_MAX_CRAWL = 80        # cap endpoints emitted per crawl
_MAX_CONTENT = 120     # cap endpoints emitted per content scan


def _as_url(value: str) -> str:
    return value if "://" in value else "https://" + clean_host(value)


def _bin(name: str) -> str:
    return ModuleStatus.IDLE if shutil.which(name) else ModuleStatus.MISSING


class KatanaTransform(Transform):
    name = "katana"
    display = "Katana (crawl)"
    category = _CAT
    input_types = (EntityType.URL, EntityType.SUBDOMAIN)
    output_types = (_EP,)
    active = True
    requires_bin = "katana"
    timeout = 180.0
    request_weight = 4

    def availability(self, settings):
        return _bin("katana")

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        target = _as_url(entity.value)
        text = await run_proc("katana", "-u", target, "-silent", "-nc",
                              "-d", "2", "-c", "10", timeout=self.timeout)
        out, seen = [], set()
        for line in text.splitlines():
            url = line.strip()
            if not url.startswith("http") or url in seen:
                continue
            seen.add(url)
            ee = ctx.child(_EP, url, source=self.name, depth=entity.depth + 1,
                           has_params=("?" in url), via="katana")
            out.append(Emit.discovered(ee, "crawl"))
            if len(out) >= _MAX_CRAWL:
                break
        return out


class FfufTransform(Transform):
    name = "ffuf"
    display = "ffuf (content)"
    category = _CAT
    input_types = (EntityType.URL, EntityType.SUBDOMAIN)
    output_types = (_EP,)
    active = True
    requires_bin = "ffuf"
    timeout = 240.0
    request_weight = 8

    def availability(self, settings):
        if not shutil.which("ffuf"):
            return ModuleStatus.MISSING
        return ModuleStatus.IDLE if settings.content_wordlist_path.exists() else ModuleStatus.MISSING

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        base = _as_url(entity.value).rstrip("/")
        wl = str(ctx.settings.content_wordlist_path)
        tf = tempfile.NamedTemporaryFile(suffix=".json", delete=False); tf.close()
        try:
            await run_proc("ffuf", "-u", f"{base}/FUZZ", "-w", wl,
                           "-mc", "200,204,301,302,307,401,403",
                           "-of", "json", "-o", tf.name, "-s", timeout=self.timeout)
            data = json.loads(open(tf.name, encoding="utf-8").read() or "{}")
        except Exception:  # noqa: BLE001
            data = {}
        finally:
            try:
                os.unlink(tf.name)
            except OSError:
                pass
        out = []
        for r in (data.get("results") or [])[:_MAX_CONTENT]:
            url = r.get("url", "")
            if not url:
                continue
            ee = ctx.child(_EP, url, source=self.name, depth=entity.depth + 1,
                           status=r.get("status"), via="ffuf")
            out.append(Emit.discovered(ee, "content"))
        return out


class ArjunTransform(Transform):
    name = "arjun"
    display = "Arjun (params)"
    category = _CAT
    input_types = (EntityType.URL, EntityType.ENDPOINT)
    output_types = (_EP,)
    active = True
    requires_bin = "arjun"
    timeout = 180.0
    request_weight = 5

    def availability(self, settings):
        return _bin("arjun")

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        url = _as_url(entity.value)
        if "?" in url:                       # already parameterised, skip
            return []
        tf = tempfile.NamedTemporaryFile(suffix=".json", delete=False); tf.close()
        try:
            await run_proc("arjun", "-u", url, "-oJ", tf.name, "-q",
                           timeout=self.timeout)
            data = json.loads(open(tf.name, encoding="utf-8").read() or "{}")
        except Exception:  # noqa: BLE001
            data = {}
        finally:
            try:
                os.unlink(tf.name)
            except OSError:
                pass
        params = self._extract_params(data)
        if not params:
            return []
        probe = url + "?" + "&".join(f"{p}=1" for p in params[:12])
        ee = ctx.child(_EP, probe, source=self.name, depth=entity.depth + 1,
                       has_params=True, params=params, via="arjun")
        return [Emit.discovered(ee, "params")]

    @staticmethod
    def _extract_params(data) -> list[str]:
        found: list[str] = []
        if isinstance(data, dict):
            for v in data.values():
                if isinstance(v, list):
                    found += [p for p in v if isinstance(p, str)]
                elif isinstance(v, dict):
                    for vv in v.values():
                        if isinstance(vv, list):
                            found += [p for p in vv if isinstance(p, str)]
        return list(dict.fromkeys(found))


class DalfoxTransform(Transform):
    name = "dalfox"
    display = "Dalfox (XSS)"
    category = _CAT
    input_types = (EntityType.URL, EntityType.ENDPOINT)
    output_types = (_VULN,)
    active = True
    requires_bin = "dalfox"
    timeout = 180.0
    request_weight = 6

    def availability(self, settings):
        return _bin("dalfox")

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        url = _as_url(entity.value)
        if "?" not in url:                   # XSS testing needs parameters
            return []
        text = await run_proc("dalfox", "url", url, "--format", "json",
                              "--silence", "--no-color", timeout=self.timeout)
        try:
            issues = json.loads(text) if text.strip() else []
        except json.JSONDecodeError:
            issues = []
        out = []
        for i, iss in enumerate(issues if isinstance(issues, list) else []):
            poc = iss.get("poc") or iss.get("data") or url
            itype = iss.get("inject_type") or iss.get("type") or "reflected"
            ve = ctx.child(_VULN, f"xss:{itype}:{i} @ {url[:80]}", source=self.name,
                           depth=entity.depth + 1, name=f"Reflected XSS ({itype})",
                           matched_at=url, poc=poc, validated=True, via="dalfox")
            ve.risk = "high"
            ve.risk_reason = f"Reflected XSS ({itype}), {str(poc)[:160]}"
            out.append(Emit.discovered(ve, "xss"))
        return out
