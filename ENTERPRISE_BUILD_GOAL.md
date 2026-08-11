# TOP RECON — Enterprise Build Goal

> Paste the block below as a `/goal` to have the 10 enterprise capabilities added
> structurally to the existing application. It is written to respect the current
> architecture (`core/` engine, `transforms/`, `gui/`, `config/`, `profiles/`,
> `audit/`, `reports/`) and to keep the standalone single-analyst app working at
> every step.

---

## GOAL

Evolve TOP RECON from a single-analyst desktop tool into an **enterprise
Attack-Surface-Management (ASM) platform**, implementing the ten capabilities
below **incrementally and non-destructively**. The existing PyQt6 desktop app
must keep running in "local mode" after every phase; enterprise features are
additive and enabled by configuration. Do not rewrite working code — extend it.
Preserve the GUI-agnostic engine (`core/`), the transform registry, the
Authorization Gate, the audit log, and the current dark UI.

### Global principles (apply to every phase)
- **Layering:** keep `core/` (engine, entity model, graph, risk) free of Qt,
  DB, and network-framework imports. New infrastructure lives in new top-level
  packages: `platform/` (datastore, API, auth, tenancy), `integrations/`
  (outbound connectors), `scheduler/` (monitoring), `workers/` (distributed),
  `enrich/` (threat/exploit intel), `compliance/`, `evidence/`, `deploy/`.
- **Config-gated:** every enterprise feature is off by default and switched on
  via `config/settings.py` (new keys) or env vars, degrading gracefully when a
  dependency (DB, queue, vault) is absent — exactly like the current "Needs Key"
  pattern.
- **Contracts first:** for each phase define typed interfaces (Protocols /
  dataclasses) before implementations, so a local no-op backend and a real
  backend are interchangeable (e.g. `Datastore`, `SecretProvider`, `Notifier`,
  `TicketSink`, `EvidenceStore`).
- **Tests:** add unit tests per module under `tests/`; each phase ships with a
  smoke test that proves local mode is unaffected.
- **No secrets in code**; no plaintext credentials beyond the current dev
  `config/.env`. Reuse the Authorization Gate + audit chain for anything that
  touches a target.
- Show me the interface/scaffold for each phase before wiring the full backend.

---

## PHASE 1 — Platform foundation (datastore, API, headless)

**Feature 4 — Central datastore + REST/GraphQL API + headless mode.**

1. **Datastore abstraction** (`platform/store/`): define a `Datastore` Protocol
   (scans, entities, edges, findings, attestations, users, tenants, settings).
   Provide two backends: `JsonStore` (wraps the current `profiles/` files, the
   default, zero new deps) and `PostgresStore` (SQLAlchemy 2.x; enabled when
   `TOPRECON_DATABASE_URL` is set). Migrations via Alembic. Persist a scan as a
   normalized record set, not a JSON blob, so diffs and queries are cheap.
2. **Repository layer**: the engine and GUI read/write through repositories, not
   files directly. Keep `EntityGraph` as the in-memory working model; add
   `store.save_scan(graph, meta)` / `store.load_scan(id)` adapters.
3. **Headless runner** (`platform/headless.py` + `run_headless.py`): run a full
   scan from CLI/CI with no Qt — `python run_headless.py --target acme.com
   --profile passive --out json`. It drives the existing `PivotEngine` with a
   console event sink instead of `EngineBridge`. Exit non-zero if new criticals
   appear (for CI gating).
4. **API service** (`platform/api/`): FastAPI app exposing REST
   (`/scans`, `/entities`, `/findings`, `/diffs`, `/scope`) plus an optional
   GraphQL endpoint (Strawberry). Pydantic schemas mirror the entity model.
   The API and the GUI both talk to the same `Datastore`. Uvicorn entrypoint
   `run_api.py`. OpenAPI docs auto-generated.
- **Acceptance:** local GUI still works with `JsonStore`; with Postgres set, a
  scan run in the GUI is visible via the API and vice-versa; `run_headless.py`
  produces identical entities to the GUI for the same target.

---

## PHASE 2 — Identity, tenancy, access control

**Feature 3 — Multi-tenant workspaces + RBAC + SSO/SAML.**

1. **Tenancy model** (`platform/tenancy.py`): every stored row is scoped by
   `tenant_id`; a `Workspace` groups scopes, scans, and members. `JsonStore`
   uses per-tenant subfolders; `PostgresStore` uses a `tenant_id` column + row
   filters. All repository queries take a `Principal` (tenant + role) and filter
   by it — enforce isolation at the data layer, not the UI.
2. **RBAC** (`platform/authz.py`): roles `admin | analyst | viewer`; a
   permission matrix (manage-scope, run-scan, edit-keys, manage-users,
   read-only). Decorate API routes and gate GUI actions (hide/disable controls
   the role can't use). Default local mode = a single implicit `admin`.
3. **AuthN** (`platform/auth/`): pluggable `AuthProvider` — `LocalAuth`
   (dev only) and `OIDCAuth`/`SAMLAuth` (Authlib / python3-saml) for Okta /
   Entra ID. Sessions via signed JWT; the API validates bearer tokens. SSO is
   config-gated; MFA is delegated to the IdP.
4. **GUI**: add a lightweight sign-in when a remote platform is configured; show
   the current workspace + role in the title bar; a workspace switcher.
- **Acceptance:** two tenants cannot see each other's data through API or GUI;
  a `viewer` cannot start a scan or edit keys; local mode needs no login.

---

## PHASE 3 — Continuous monitoring + alerting + integrations

**Feature 1 — Continuous monitoring + scheduling + diff alerting.**
**Feature 2 — SIEM/SOAR + ticketing integration.**

1. **Scheduler** (`scheduler/`): APScheduler-based recurring scans per scope
   (cron expressions). Each run stores a scan and computes a **diff** against the
   previous baseline for that scope (new/changed/resolved entities and findings)
   — extend the existing history/diff foundation in `profiles/`.
2. **Alerting** (`scheduler/alerts.py`): a `Notifier` Protocol; a diff that
   introduces a new exposure at/above a configurable severity emits an alert.
   **Delta-only** by default to avoid noise. Sinks: email (SMTP), Slack/Teams
   webhook, generic webhook. Batch + rate-limit alerts.
3. **Integrations** (`integrations/`): a `Sink` Protocol with connectors —
   **SIEM**: syslog/CEF, Splunk HEC, Microsoft Sentinel, Elastic; **Ticketing**:
   Jira and ServiceNow (auto-open a ticket per new finding with severity, asset,
   evidence link, SLA, owner). Connectors are key-gated and reuse the existing
   API-keys dialog + `Needs Key` UX. Map findings to CEF fields once, centrally.
4. **GUI**: a "Monitoring" panel — schedules, last run, diff summary, alert log;
   an "Integrations" config surface mirroring the keys dialog.
- **Acceptance:** a scheduled re-scan that finds a new open port fires exactly
  one alert and (if configured) opens one Jira ticket; re-running with no change
  fires nothing.

---

## PHASE 4 — Exploitability, compliance, scope governance

**Feature 5 — Exploitability-driven risk (KEV / EPSS / CVSS) + SLA tracking.**
**Feature 6 — Compliance mapping.**
**Feature 7 — Scope governance at scale.**

1. **Enrichment** (`enrich/`): for each discovered CVE, attach **CVSS**, **EPSS**
   (FIRST.org feed) and **CISA KEV** membership. Extend `core/risk.py`'s
   `Finding` with `epss`, `kev`, `cvss`, and a composite **priority score**;
   sort the Attack-Surface panel by real exploitability, not raw severity. Cache
   feeds locally with periodic refresh; degrade gracefully offline.
2. **Remediation SLAs** (`platform/sla.py`): assign due dates by severity/
   priority, track time-to-remediate, flag overdue, and expose a trend series
   for an exec dashboard. Store finding lifecycle state
   (`open | accepted | false-positive | remediated`) — this also delivers a
   **triage workflow** (tagging + notes) on findings.
3. **Compliance mapping** (`compliance/`): a data-driven map from finding
   category → controls in **CIS, NIST CSF, ISO 27001, PCI-DSS, SOC 2**, layered
   on the existing MITRE ATT&CK mapping. Generate audit-ready reports (extend
   `reports/`) grouped by framework control.
4. **Scope governance** (`platform/scope.py`): import scope from **ASN, CIDR,
   CSV, or CMDB**; explicit **allow/deny lists**; **wildcard-DNS detection** to
   suppress noise; and a hard guardrail in the engine that refuses to enqueue or
   probe out-of-scope hosts/IPs (defense-in-depth around the Authorization Gate).
- **Acceptance:** a KEV-listed exposed service ranks above a high-CVSS but
  low-EPSS one; a report renders findings under PCI/NIST controls; the engine
  refuses an out-of-scope IP even if a transform emits it.

---

## PHASE 5 — Scale, trust, and deployability

**Feature 8 — Distributed workers + secrets vault.**
**Feature 9 — Evidence capture + immutable signed audit log.**
**Feature 10 — Deployability.**

1. **Distributed workers** (`workers/`): make transform execution dispatchable to
   a queue (Celery/RQ over Redis) so scans scale horizontally; the current async
   in-process pool remains the default. The engine already isolates a transform
   as a unit of work — wrap that unit as a task. Global + per-source rate limits
   become distributed (shared token bucket in Redis).
2. **Secrets vault** (`platform/secrets.py`): a `SecretProvider` Protocol;
   backends `EnvProvider` (current `.env`, default) and `VaultProvider` /
   `KmsProvider` (HashiCorp Vault, AWS/Azure KMS) with rotation + access
   auditing. All key reads route through it.
3. **Evidence capture** (`evidence/`): for live web hosts, capture screenshots
   (Playwright, gated behind active-scan authorization), raw response headers,
   DNS answers, timestamps, and content hashes; attach them to entities/findings
   so reports are defensible. Store via an `EvidenceStore` (filesystem or S3).
4. **Immutable audit log** (`audit/`): upgrade the current attestation log to a
   **hash-chained, append-only, signed** ledger (each entry references the prior
   hash; optional signing key) covering scans, attestations, key changes, and
   user actions. Provide a verify command.
5. **Deployability** (`deploy/`): Dockerfiles (GUI-less API + worker + scheduler
   images), docker-compose for a full stack, and a Helm chart. An
   **air-gapped/offline mode** that bundles feeds/wordlists and disables outbound
   calls. Document licensing hooks (entitlement check stub) without enforcing a
   paywall in OSS mode.
- **Acceptance:** a scan of a large scope fans out across ≥2 workers; keys can
  come from Vault with `.env` untouched in local mode; the audit ledger verifies
  and detects tampering; `docker compose up` brings up API + worker + scheduler.

---

## ORDER OF WORK
1. Phase 1 (datastore + API + headless) — the spine everything else needs.
2. Phase 2 (tenancy + RBAC + SSO) — before any shared/remote use.
3. Phase 3 (monitoring + alerting + integrations) — the day-one operational win.
4. Phase 4 (exploitability + compliance + scope) — the analyst/CISO value.
5. Phase 5 (workers + vault + evidence + audit + deploy) — scale, trust, ship.

After each phase: run the full test suite, prove local desktop mode is
unchanged, update `README.md` and `requirements.txt` (new deps optional/extras),
and pause for review before the next phase. Keep commits small and per-module.
Do not compile to an executable; keep everything runnable Python source.
