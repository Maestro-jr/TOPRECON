"""
Vulnerability-intelligence transforms, turn discovered assets into a
prioritised, validated vulnerability map that auto-pivots off recon.

  * CveMatchTransform  (passive), correlates CVEs already surfaced on a Service
    (e.g. by Shodan) into ranked Vulnerability entities.
  * NucleiTransform    (active) , runs Nuclei against live hosts/URLs; every
    match becomes a validated Vulnerability, CVE-tagged ones enriched.
  * TestSslTransform   (active) , testssl.sh TLS weaknesses as Vulnerabilities.

Every Vulnerability is enriched with CISA-KEV / EPSS / CVSS and carries a
``priority`` so the Attack-Surface panel ranks by real exploitability. Active
tools only run when active scanning was authorised and the binary is on PATH.
"""

from __future__ import annotations

import json
import os
import tempfile

from core.entities import Entity, EntityType
from core.transforms import (Emit, ModuleStatus, Transform, TransformContext)
from enrich.exploit_intel import intel
from .common import clean_host, run_proc

_VULN = EntityType.VULNERABILITY
_CATEGORY = "Vuln Intelligence"
_SEVS = ("critical", "high", "medium", "low", "info")


def _host_only(value: str) -> str:
    """Strip scheme/path so a URL becomes a bare host for host-oriented tools."""
    v = value.split("://", 1)[-1]
    return clean_host(v.split("/", 1)[0])


class CveMatchTransform(Transform):
    name = "cve_match"
    display = "CVE Correlation"
    category = _CATEGORY
    input_types = (EntityType.SERVICE,)
    output_types = (_VULN,)
    active = False
    timeout = 30.0

    def availability(self, settings):
        return ModuleStatus.IDLE

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        cves = list(entity.data.get("cves") or [])
        if not cves:
            return []
        enr = await intel().enrich(cves)
        out: list[Emit] = []
        for cve in cves:
            info = enr.get(cve.upper(), {})
            ve = ctx.child(
                _VULN, f"{cve} @ {entity.value}", source=self.name,
                depth=entity.depth + 1, cve=cve, name=cve, target=entity.value,
                kev=info.get("kev"), epss=info.get("epss"), cvss=info.get("cvss"),
                priority=info.get("priority"), validated=False, via="cve-correlation")
            ve.risk = info.get("severity", "medium")
            ve.risk_reason = self._reason(cve, info)
            out.append(Emit.discovered(ve, "cve"))
        return out

    @staticmethod
    def _reason(cve: str, info: dict) -> str:
        bits = [cve]
        if info.get("kev"):
            bits.append("KEV (actively exploited)")
        if info.get("epss") is not None:
            bits.append(f"EPSS {info['epss']:.0%}")
        if info.get("cvss") is not None:
            bits.append(f"CVSS {info['cvss']}")
        return " · ".join(bits)


class NucleiTransform(Transform):
    name = "nuclei"
    display = "Nuclei"
    category = _CATEGORY
    input_types = (EntityType.URL, EntityType.SUBDOMAIN, EntityType.ENDPOINT)
    output_types = (_VULN,)
    active = True
    requires_bin = "nuclei"
    timeout = 300.0
    request_weight = 5

    def availability(self, settings):
        import shutil
        return ModuleStatus.IDLE if shutil.which("nuclei") else ModuleStatus.MISSING

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        target = entity.value if "://" in entity.value else clean_host(entity.value)
        text = await run_proc("nuclei", "-u", target, "-jsonl", "-silent", "-nc",
                              timeout=self.timeout)
        parsed, cves = [], []
        for line in text.splitlines():
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = d.get("info", {}) or {}
            sev = (info.get("severity") or "info").lower()
            tid = d.get("template-id") or d.get("templateID") or "nuclei"
            matched = d.get("matched-at") or d.get("host") or target
            classn = info.get("classification") or {}
            cve_ids = [c.upper() for c in
                       (classn.get("cve-id") or classn.get("cve_id") or []) if c]
            cvss = classn.get("cvss-score") or classn.get("cvss_score")
            parsed.append((tid, info.get("name", tid), sev, matched, cve_ids, cvss))
            cves += cve_ids
        cvss_map = {}
        for _t, _n, _s, _m, ids, cv in parsed:
            for cid in ids:
                if cv:
                    try:
                        cvss_map[cid] = float(cv)
                    except (TypeError, ValueError):
                        pass
        enr = await intel().enrich(cves, cvss_map) if cves else {}
        out: list[Emit] = []
        for tid, name, sev, matched, cve_ids, _cv in parsed:
            data = dict(template=tid, name=name, matched_at=matched,
                        validated=True, via="nuclei")
            priority = None
            if cve_ids:
                cid = cve_ids[0]
                info = enr.get(cid, {})
                data.update(cve=cid, kev=info.get("kev"), epss=info.get("epss"),
                            cvss=info.get("cvss"))
                priority = info.get("priority")
                if info.get("kev"):
                    sev = "critical"
                sev = info.get("severity", sev)
            data["priority"] = priority
            ve = ctx.child(_VULN, f"{tid} @ {matched}", source=self.name,
                           depth=entity.depth + 1, **data)
            ve.risk = sev if sev in _SEVS else "medium"
            ve.risk_reason = f"Nuclei: {name}" + (f" ({cve_ids[0]})" if cve_ids else "")
            out.append(Emit.discovered(ve, "nuclei"))
        return out


class TestSslTransform(Transform):
    name = "testssl"
    display = "testssl.sh (TLS)"
    category = _CATEGORY
    input_types = (EntityType.URL, EntityType.SUBDOMAIN, EntityType.IP_ADDRESS)
    output_types = (_VULN,)
    active = True
    requires_bin = "testssl.sh"
    timeout = 300.0
    request_weight = 4

    def availability(self, settings):
        import shutil
        return ModuleStatus.IDLE if shutil.which("testssl.sh") else ModuleStatus.MISSING

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        host = _host_only(entity.value)
        tf = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        tf.close()
        try:
            await run_proc("testssl.sh", "--quiet", "--color", "0",
                           "--severity", "LOW", "--jsonfile", tf.name, host,
                           timeout=self.timeout)
            rows = json.loads(open(tf.name, encoding="utf-8").read() or "[]")
        except Exception:  # noqa: BLE001
            rows = []
        finally:
            try:
                os.unlink(tf.name)
            except OSError:
                pass
        smap = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
        out: list[Emit] = []
        for r in rows if isinstance(rows, list) else []:
            sev = smap.get(str(r.get("severity", "")).upper())
            if not sev:
                continue
            fid = r.get("id", "tls")
            finding = str(r.get("finding", ""))[:200]
            ve = ctx.child(_VULN, f"tls:{fid} @ {host}", source=self.name,
                           depth=entity.depth + 1, name=fid, detail=finding,
                           matched_at=host, validated=True, via="testssl")
            ve.risk = sev
            ve.risk_reason = f"TLS · {fid}: {finding}"
            out.append(Emit.discovered(ve, "tls"))
        return out
