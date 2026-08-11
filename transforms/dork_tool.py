"""
Google Dorks transform — opt-in, passive search-engine exposure discovery.

Enabled with the "Run Google Dorks" checkbox at launch. Runs in the background
alongside recon: for the seed domain it fires a catalogue of dorks, classifies
each by severity, and streams the results to the Dorks tab via the engine's
``emit`` channel (so they never clutter the entity graph). With a Google Custom
Search key it fetches live hits; without one it still emits the classified
catalogue as clickable queries to run manually. Uses the official API only —
never scrapes or bypasses bot-detection.
"""

from __future__ import annotations

import asyncio
import urllib.parse as _up

from core.entities import Entity, EntityType
from core.events import Event, EventType
from core.transforms import Emit, ModuleStatus, Transform, TransformContext
from .common import clean_host, http_client


# (id, category, severity, template, description). {d} = the seed domain.
DORKS = [
    # ---- CRITICAL: secrets, dumps, keys, source ----
    ("env-config",   "Exposed config",   "critical",
     "site:{d} ext:env | ext:ini | ext:cfg | ext:conf | ext:yaml",
     "Configuration files that frequently hold credentials / API keys."),
    ("db-dumps",     "Database dumps",    "critical",
     "site:{d} ext:sql | ext:dbf | ext:mdb | ext:sqlite",
     "Exposed database dumps — direct data disclosure."),
    ("backups",      "Backup files",      "critical",
     "site:{d} ext:bak | ext:old | ext:backup | ext:swp | ext:tar | ext:gz",
     "Backup / archive files often contain source code or secrets."),
    ("private-keys", "Private keys",      "critical",
     "site:{d} ext:pem | ext:ppk | ext:key | ext:pfx | ext:p12",
     "Exposed private keys / certificates."),
    ("git-exposure", "Git exposure",      "critical",
     'inurl:"/.git" site:{d}',
     "Exposed .git directory — full source-code disclosure."),
    ("logs-creds",   "Credential leaks",  "critical",
     'site:{d} ext:log intext:password | intext:passwd | intext:pwd',
     "Log files that contain credentials."),
    ("wp-config",    "WP config",         "critical",
     "site:{d} inurl:wp-config",
     "WordPress wp-config.php — database credentials."),

    # ---- HIGH: panels, dev tools, info disclosure ----
    ("admin-panels", "Admin / login",     "high",
     "site:{d} inurl:admin | inurl:login | inurl:signin | inurl:portal",
     "Administrative & authentication portals."),
    ("phpmyadmin",   "phpMyAdmin",        "high",
     "site:{d} inurl:phpmyadmin | intitle:phpMyAdmin",
     "Exposed phpMyAdmin database console."),
    ("ci-tools",     "CI / dashboards",   "high",
     "site:{d} inurl:jenkins | inurl:grafana | inurl:kibana | inurl:gitlab",
     "Exposed dev / monitoring dashboards."),
    ("api-docs",     "API docs",          "high",
     "site:{d} inurl:swagger | inurl:api-docs | inurl:graphql | inurl:/v2/api-docs",
     "Exposed API documentation / schema."),
    ("sql-errors",   "SQL errors",        "high",
     'site:{d} intext:"sql syntax near" | intext:"syntax error has occurred"',
     "SQL error messages — injection & schema disclosure."),
    ("code-leaks",   "Code / secret leaks", "high",
     'site:github.com | site:gitlab.com | site:pastebin.com "{d}"',
     "Org code / secrets exposed on public repos & paste sites."),

    # ---- MEDIUM: listings, docs, non-prod ----
    ("dir-listing",  "Directory listing", "medium",
     'site:{d} intitle:"index of"',
     "Open directory listing — browsable file trees."),
    ("sensitive-docs", "Sensitive docs",  "medium",
     'site:{d} ext:pdf | ext:doc | ext:xls | ext:xlsx intext:confidential | intext:internal',
     "Documents marked confidential / internal."),
    ("config-files", "Config files",      "medium",
     "site:{d} ext:json | ext:xml | ext:yml inurl:config",
     "Application configuration files."),
    ("non-prod",     "Non-prod hosts",    "medium",
     "site:{d} inurl:staging | inurl:dev | inurl:test | inurl:uat | inurl:sandbox",
     "Staging / dev / test environments."),
    ("upload-dirs",  "Upload dirs",       "medium",
     "site:{d} inurl:upload | inurl:uploads | inurl:files | inurl:attachments",
     "Upload directories — possible unrestricted files."),
    ("open-redirect", "Open redirect",    "medium",
     "site:{d} inurl:redirect | inurl:url= | inurl:return= | inurl:next=",
     "Parameters that may allow open redirects."),
    ("cloud-buckets", "Cloud storage",    "medium",
     'site:s3.amazonaws.com | site:blob.core.windows.net | site:storage.googleapis.com "{d}"',
     "References to org cloud-storage buckets."),

    # ---- LOW / INFO: footprint ----
    ("subdomains",   "Subdomain footprint", "low",
     "site:*.{d} -www",
     "Subdomains indexed by the search engine."),
    ("office-docs",  "Published docs",    "low",
     "site:{d} ext:doc | ext:docx | ext:ppt | ext:pptx",
     "Published Office documents (metadata leakage)."),
    ("boards",       "Boards / tickets",  "low",
     'site:trello.com | site:atlassian.net "{d}"',
     "Public project boards / tickets referencing the org."),
    ("footprint",    "Indexed footprint", "info",
     "site:{d}",
     "General indexed footprint — pages the engine knows about."),
]


class GoogleDorkTransform(Transform):
    name = "google_dork"
    display = "Google Dorks"
    category = "Search / Dorks"
    input_types = (EntityType.DOMAIN,)
    output_types = ()
    active = False
    opt_in = True          # only runs when enabled at launch
    request_weight = 1
    timeout = 600.0        # long streaming job

    def availability(self, settings):
        # Always available — works in catalogue mode even without a CSE key.
        return ModuleStatus.IDLE

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        domain = clean_host(entity.value)
        key = ctx.settings.get_key("google_cse")
        cx = ctx.settings.get_key("google_cx")
        api = bool(key and cx)
        ctx.log(f"Google Dorks: {'live search' if api else 'catalogue'} mode on "
                f"{domain} ({len(DORKS)} dorks)")
        quota_hit = False
        for did, category, severity, template, desc in DORKS:
            query = template.format(d=domain)
            search_url = "https://www.google.com/search?q=" + _up.quote(query)
            hits: list[dict] = []
            mode = "catalogue"
            sev = severity
            if api and not quota_hit:
                try:
                    hits = await self._search(key, cx, query)
                    mode = "searched"
                    # A dork with no hits is a "clear" info result.
                    sev = severity if hits else "info"
                except _Quota:
                    quota_hit = True
                    mode = "quota"
                except Exception:  # noqa: BLE001 — one dork must not stop the rest
                    mode = "error"
                await asyncio.sleep(0.4)   # be polite to the API
            payload = {
                "id": did, "category": category, "severity": sev,
                "query": query, "description": desc, "hits": len(hits),
                "results": hits, "search_url": search_url, "mode": mode,
            }
            if ctx.emit is not None:
                ctx.emit(Event(EventType.DORK, payload=payload))
            if hits:
                ctx.log(f"Dork [{severity}] {category}: {len(hits)} hit(s)",
                        level="discovery")
        return []

    @staticmethod
    async def _search(key: str, cx: str, query: str) -> list[dict]:
        resp = await http_client().get(
            "https://www.googleapis.com/customsearch/v1",
            params={"key": key, "cx": cx, "q": query, "num": 10}, timeout=20.0)
        if resp.status_code == 429:
            raise _Quota()
        data = resp.json()
        if isinstance(data, dict) and data.get("error"):
            reason = str(data["error"]).lower()
            if "quota" in reason or "rate" in reason:
                raise _Quota()
            return []
        return [{"title": it.get("title", ""), "link": it.get("link", ""),
                 "snippet": it.get("snippet", "")}
                for it in (data.get("items") or [])]


class _Quota(Exception):
    """Raised when the search API's daily quota / rate limit is exhausted."""
