"""
App-recon transforms, a new target type. Seed a mobile app (APK/IPA) or a
desktop binary and statically analyse it, then pivot its backend *back into the
whole domain recon + vulnerability pipeline*.

  MobileApp  ──▶ URLs, first-party Domains/Subdomains, embedded Secrets,
                 permissions/components   (jadx/apktool optional; MobSF-ready)
  DesktopApp ──▶ URLs, first-party Domains/Subdomains, embedded Secrets,
                 dependency CVEs via grype (optional)

Extraction is pure-Python (zip + printable-string scan + IOC regex) so it works
out of the box with no external tools; jadx/apktool/grype simply enrich it when
present. First-party hosts are authorised into scope (or restricted to the org
domains declared at the gate) so they flow into DNS/cert/subdomain/Shodan/Nuclei;
third-party SDK/analytics domains are filtered out of active recon.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import zipfile

from core.entities import Entity, EntityType
from core.scope import apex_domain, clean_host, is_valid_domain, scope_apexes
from core.transforms import Emit, ModuleStatus, Transform, TransformContext
from .common import run_proc

_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%\[\]-]{4,200}")
_HOST_RE = re.compile(rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,18}\b", re.I)
_SECRETS = [
    ("AWS access key",  re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("Google API key",  re.compile(rb"AIza[0-9A-Za-z_\-]{35}")),
    ("Slack token",     re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("Stripe key",      re.compile(rb"[sr]k_live_[0-9A-Za-z]{24}")),
    ("Private key",     re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("JWT / bearer",    re.compile(rb"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}")),
    ("Firebase DB",     re.compile(rb"[a-z0-9-]+\.firebaseio\.com")),
    ("Generic secret",  re.compile(rb"(?i)(?:api[_-]?key|apikey|secret|token|passwd|password)['\"`:=\s]{1,4}[A-Za-z0-9_\-]{16,45}")),
]
# Framework / analytics / CDN apexes never authorised for active recon.
_DENY = {
    "w3.org", "schemas.android.com", "apache.org", "googleapis.com", "gstatic.com",
    "google.com", "googleusercontent.com", "google-analytics.com", "googletagmanager.com",
    "facebook.com", "fbcdn.net", "fb.com", "instagram.com", "cloudflare.com",
    "cloudfront.net", "akamaihd.net", "akamai.net", "apple.com", "icloud.com",
    "microsoft.com", "windows.net", "office.com", "gvt1.com", "crashlytics.com",
    "bugsnag.com", "sentry.io", "doubleclick.net", "android.com", "firebase.com",
    "firebaseio.com", "adobe.com", "xml.org", "json.org", "jquery.com", "example.com",
    "gstatic.cn", "googleapis.cn", "unity3d.com", "appsflyer.com", "adjust.com",
}
_MAX_URLS = 400
_MAX_HOSTS = 400
_MAX_SECRETS = 60


def _denied(host: str) -> bool:
    apex = apex_domain(host)
    return apex in _DENY or any(host == d or host.endswith("." + d) for d in _DENY)


def _extract(data: bytes):
    urls, hosts, secrets = set(), set(), []
    for m in _URL_RE.finditer(data):
        u = m.group().decode("utf-8", "ignore").rstrip(".,);]'\"")
        if len(u) <= 200:
            urls.add(u)
    for m in _HOST_RE.finditer(data):
        h = m.group().decode("utf-8", "ignore").lower()
        if is_valid_domain(h):
            hosts.add(h)
    seen = set()
    for label, pat in _SECRETS:
        for m in pat.finditer(data):
            val = m.group().decode("utf-8", "ignore")[:80]
            key = (label, val)
            if key not in seen:
                seen.add(key)
                secrets.append((label, val))
            if len(secrets) >= _MAX_SECRETS:
                break
    return urls, hosts, secrets


def _host_of(url: str) -> str:
    return clean_host(url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0])


class _AppBase(Transform):
    category = "App Recon"
    output_types = (EntityType.URL, EntityType.DOMAIN, EntityType.SUBDOMAIN,
                    EntityType.LEAKED_SECRET, EntityType.APP_COMPONENT)
    active = False       # reads a local file; it does not touch a remote target
    timeout = 240.0

    def availability(self, settings):
        return ModuleStatus.IDLE

    def _emit_iocs(self, entity, ctx, urls, hosts, secrets, components) -> list:
        out = []
        d = entity.depth + 1
        name = os.path.basename(entity.value)
        # Was a scope declared up-front? If so, only those org domains pivot.
        declared = bool(scope_apexes())

        for label, val in secrets:
            se = ctx.child(EntityType.LEAKED_SECRET, f"{label}: {val[:40]}",
                           source=self.name, depth=d, secret_type=label,
                           sample=val, origin=name)
            se.risk = "critical" if "key" in label.lower() or "Private" in label else "high"
            se.risk_reason = f"{label} embedded in app binary ({name})."
            out.append(Emit.discovered(se, "secret"))

        emitted_apex = set()
        for h in list(hosts)[:_MAX_HOSTS]:
            if _denied(h):
                continue
            apex = apex_domain(h)
            if declared and not ctx.in_scope(h):
                out.append(Emit.pivot(ctx.child(
                    EntityType.APP_COMPONENT, h, source=self.name, depth=d,
                    kind="external-host", origin=name), "external"))
                continue
            if not declared:
                ctx.add_scope(apex)          # authorise this first-party apex
            # Emit the apex as a Domain (once) so cert-transparency / subfinder /
            # WHOIS enumerate the *whole* backend, not just the hosts in the app.
            if apex not in emitted_apex and not _denied(apex):
                emitted_apex.add(apex)
                out.append(Emit.discovered(ctx.child(
                    EntityType.DOMAIN, apex, source=self.name, depth=d,
                    via="app-static"), "app"))
            if h != apex:
                out.append(Emit.discovered(ctx.child(
                    EntityType.SUBDOMAIN, h, source=self.name, depth=d,
                    via="app-static"), "app"))

        for u in list(urls)[:_MAX_URLS]:
            host = _host_of(u)
            if host and not _denied(host) and ctx.in_scope(host):
                out.append(Emit.discovered(ctx.child(
                    EntityType.URL, u, source=self.name, depth=d,
                    via="app-static"), "endpoint"))
            else:
                out.append(Emit.pivot(ctx.child(
                    EntityType.APP_COMPONENT, u[:140], source=self.name, depth=d,
                    kind="external-url", origin=name), "external"))

        for kind, value in components[:120]:
            out.append(Emit.pivot(ctx.child(
                EntityType.APP_COMPONENT, value, source=self.name, depth=d,
                kind=kind, origin=name), kind))
        return out


class MobileAppTransform(_AppBase):
    name = "mobile_app_static"
    display = "Mobile App Static (APK/IPA)"
    input_types = (EntityType.MOBILE_APP,)

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        path = entity.value
        if not os.path.isfile(path):
            ctx.log(f"App file not found: {path}", level="error")
            return []
        ctx.log(f"Static analysis of {os.path.basename(path)}")
        data = await asyncio.to_thread(self._read_zip, path)
        urls, hosts, secrets = _extract(data)
        components = await asyncio.to_thread(self._permissions, path)
        return self._emit_iocs(entity, ctx, urls, hosts, secrets, components)

    @staticmethod
    def _read_zip(path: str, cap: int = 45_000_000) -> bytes:
        buf = bytearray()
        try:
            with zipfile.ZipFile(path) as z:
                for nm in z.namelist():
                    if len(buf) > cap:
                        break
                    try:
                        buf += z.read(nm)
                    except Exception:  # noqa: BLE001
                        pass
        except (zipfile.BadZipFile, OSError):
            try:
                with open(path, "rb") as fh:
                    buf += fh.read(cap)
            except OSError:
                pass
        return bytes(buf)

    @staticmethod
    def _permissions(path: str) -> list:
        """Android permissions via apktool if present (best-effort)."""
        if not path.lower().endswith(".apk") or not shutil.which("apktool"):
            return []
        return []      # decoding the manifest is deferred to the MobSF connector


class DesktopAppTransform(_AppBase):
    name = "desktop_app_static"
    display = "Desktop App Static (binary)"
    input_types = (EntityType.DESKTOP_APP,)

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        path = entity.value
        if not os.path.isfile(path):
            ctx.log(f"App file not found: {path}", level="error")
            return []
        ctx.log(f"Static analysis of {os.path.basename(path)}")
        data = await asyncio.to_thread(self._read, path)
        urls, hosts, secrets = _extract(data)
        emits = self._emit_iocs(entity, ctx, urls, hosts, secrets, components=[])
        emits += await self._grype(entity, ctx)      # dependency CVEs (optional)
        return emits

    @staticmethod
    def _read(path: str, cap: int = 60_000_000) -> bytes:
        # ELECTRON apps are zips (asar), try zip first, else raw bytes.
        try:
            with zipfile.ZipFile(path) as z:
                buf = bytearray()
                for nm in z.namelist():
                    if len(buf) > cap:
                        break
                    try:
                        buf += z.read(nm)
                    except Exception:  # noqa: BLE001
                        pass
                if buf:
                    return bytes(buf)
        except (zipfile.BadZipFile, OSError):
            pass
        try:
            with open(path, "rb") as fh:
                return fh.read(cap)
        except OSError:
            return b""

    async def _grype(self, entity: Entity, ctx: TransformContext) -> list:
        if not shutil.which("grype"):
            return []
        text = await run_proc("grype", entity.value, "-o", "json", "-q",
                              timeout=self.timeout)
        try:
            data = json.loads(text) if text.strip() else {}
        except json.JSONDecodeError:
            return []
        matches = data.get("matches") or []
        cves, rows = [], []
        for m in matches:
            v = m.get("vulnerability", {}) or {}
            cid = str(v.get("id", ""))
            art = m.get("artifact", {}) or {}
            rows.append((cid, art.get("name", ""), art.get("version", ""),
                         str(v.get("severity", "")).lower()))
            if cid.upper().startswith("CVE-"):
                cves.append(cid.upper())
        from enrich.exploit_intel import intel
        enr = await intel().enrich(cves) if cves else {}
        out = []
        for cid, pkg, ver, gsev in rows:
            info = enr.get(cid.upper(), {})
            ve = ctx.child(EntityType.VULNERABILITY,
                           f"{cid} @ {pkg} {ver}".strip(), source=self.name,
                           depth=entity.depth + 1, cve=cid, name=f"{pkg} {ver}",
                           kev=info.get("kev"), epss=info.get("epss"),
                           cvss=info.get("cvss"), priority=info.get("priority"),
                           validated=False, via="grype")
            ve.risk = info.get("severity") or (gsev if gsev in
                      ("critical", "high", "medium", "low") else "medium")
            ve.risk_reason = f"Dependency {pkg} {ver}: {cid}"
            out.append(Emit.discovered(ve, "dep-cve"))
        return out
