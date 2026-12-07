# TOP RECON

**Authorized organizational attack-surface reconnaissance and offensive-automation platform.**

TOP RECON maps an organization's own external attack surface (domains,
subdomains, DNS, certificates, exposed services, technology stacks, cloud
buckets, code and secret leaks, and brand-impersonation domains) and fuses every
source into one live **entity graph** driven by an auto-pivoting "hive-mind"
engine. On top of recon it adds vulnerability intelligence, web-app depth, mobile
and desktop app recon, safe finding validation, human-gated safe proof-of-concept,
and an AI analyst that triages findings and writes the report.

It ships in two forms that share the exact same engine:

- a **desktop GUI** (`python run.py`), and
- a **cross-platform CLI** (`toprecon ...`) for Linux, macOS and Windows.

> TOP RECON targets **organizational infrastructure only** and performs **no
> person-targeting**. A mandatory authorization gate requires you to attest
> ownership or written authorization before any scan runs, and every attestation
> is written to an audit log. Active scanning and safe proof-of-concept each
> require their own separate, explicit authorization.

---

## Install

```bash
pip install -r requirements.txt
```

Requires Python 3.10 or newer. This is runnable Python source; it is not packaged
to an executable.

Optionally, install the console scripts so `toprecon` is on your PATH:

```bash
pip install -e .
```

That gives you a real `toprecon` command (and `toprecon-gui`). If you would
rather not install anything, use the bundled launcher instead (see below).

---

## Quick start

Desktop app:

```bash
python run.py
```

Command line (no install needed):

```bash
python cli.py scan acme.com
```

Or use the bundled launcher shim, which just calls the CLI with the repo's
Python:

- Linux and macOS: `./toprecon scan acme.com`
- Windows: `toprecon.cmd scan acme.com`

If you ran `pip install -e .`, simply: `toprecon scan acme.com`.

Throughout this document `toprecon` means any of `toprecon`, `toprecon.cmd`, or
`python cli.py`.

---

## The CLI

The CLI drives the same engine, transforms, scope rules, validation, gated
exploitation, AI orchestrator, reports and history store as the GUI, with no Qt
required. Every scan still passes the mandatory authorization gate, in the
terminal, and logs the attestation just like the GUI.

```
toprecon <command> [options]
```

### Global options

| Option | Meaning |
|---|---|
| `--no-color` | Disable coloured output (also respects the `NO_COLOR` env var and non-TTY pipes). |
| `--data-dir PATH` | Use a different data directory for audit, history and reports. |
| `--version` | Print the version and exit. |
| `-h`, `--help` | Help. Works on every command, for example `toprecon scan --help`. |

### Commands at a glance

| Command | What it does |
|---|---|
| `scan` | Run a full recon scan on a target and print findings. |
| `modules` | List the transforms and whether each is ready, needs a key, or needs a tool. |
| `keys` | View or set API keys (writes `config/.env`). |
| `doctor` | Check Python packages, external tools, keys and AI status, with install hints. |
| `history` | Browse saved scan snapshots, show one, or diff the two newest. |
| `report` | Run the AI analyst (triage, next-step suggestions, or a full report) on a saved scan. |
| `exploit` | List validation candidates, or run gated read-only safe proof-of-concept. |
| `gui` | Launch the desktop app. |

### scan

Run a full recon scan and print the entity breakdown and attack-surface
findings, then save the result to history and optionally export it.

```bash
toprecon scan acme.com
toprecon scan acme.com --active --dorks --depth 3 -o out/
toprecon scan app.apk --type mobile --scope acme.com
toprecon scan acme.com --diff --show-exploits --top 0
```

| Flag | Meaning |
|---|---|
| `target` | A domain, or an app file path when `--type` is `mobile` or `desktop`. |
| `-t`, `--type {domain,mobile,desktop}` | Seed type. Auto-detected from a file extension (`.apk`, `.ipa` -> mobile; `.exe`, `.msi`, `.dmg`, `.appimage`, `.deb`, `.asar` -> desktop) when omitted. |
| `--active` | Enable active modules that directly touch the target (Nmap, httpx, katana, ffuf, arjun, dalfox, nuclei, testssl). Off by default. Requires the active attestation. |
| `--dorks` | Enable Google dorks. Needs `GOOGLE_CSE_KEY` and `GOOGLE_CSE_CX`; uses only the official Custom Search API. |
| `--depth N` | Maximum pivot depth, 0 to 4 (default from settings, normally 4). |
| `--scope D1,D2` | Extra authorized apex domains, mainly for app mode so app-extracted domains can pivot into recon. |
| `--note TEXT` | A scope note recorded in the audit log. |
| `-y`, `--i-am-authorized` | Attest authorization non-interactively. Also confirms active scanning when `--active` is set. |
| `--top N` | Show the top N findings (0 shows all; default 25). |
| `--diff` | Diff this scan against the previous snapshot for the same apex. |
| `--show-exploits` | Print the validation and exploit candidate queue (read-only listing). |
| `--no-save` | Do not save this scan to history. |
| `--no-banner` | Skip the ASCII banner. |
| `-o`, `--output DIR` | Write JSON, HTML and a Markdown report into DIR. |
| `--json FILE` / `--html FILE` / `--pdf FILE` / `--md FILE` | Export a single format to a specific path. |
| `--report` | Print the report to stdout (AI-written when an Anthropic key is set, otherwise a deterministic template). |
| `-q`, `--quiet` | Minimal output. |
| `-v`, `--verbose` | Stream every discovery and pivot. |

**Authorization.** Before a scan runs, the CLI shows the scope and asks you to
type `YES` to attest ownership or written authorization. With `--active` it also
asks you to type `ACTIVE` to confirm active scanning. Pass `-y` to attest
non-interactively (for scripts and CI). The attestation is written to
`data/audit/authorizations.jsonl`, and scan start and completion are written to
`data/audit/events.jsonl`.

### modules

List every transform and its availability. Handy for seeing what will run and
what is gated on a key or a tool.

```bash
toprecon modules
toprecon modules --available     # only modules that are ready now
toprecon modules --active        # only active (target-touching) modules
toprecon modules --missing       # only modules needing a key or a binary
```

### keys

View or set the optional API keys. Keys are written to the git-ignored
`config/.env` and applied immediately. Key ids are the short names shown by
`keys list` (for example `shodan`, `virustotal`, `anthropic`, `google_cse`).

```bash
toprecon keys list
toprecon keys set anthropic            # prompts for the value, hidden input
toprecon keys set shodan YOUR_KEY      # or pass it inline
toprecon keys unset shodan
```

### doctor

Check the environment: Python packages, the optional external tools (with a
per-tool install hint for anything missing), how many keys are set, and the AI
status.

```bash
toprecon doctor
```

### history

Every completed scan is snapshotted to `data/profiles/<apex>/<timestamp>.json`.

```bash
toprecon history list acme.com          # snapshots for an apex, newest first
toprecon history show acme.com          # summarize the newest snapshot
toprecon history show path/to/snap.json # or summarize a specific file
toprecon history diff acme.com          # diff the two newest snapshots
```

### report

Run the AI analyst on a saved scan. `report` accepts a snapshot path or an apex
(it uses the newest snapshot for that apex).

```bash
toprecon report acme.com                # full report to stdout
toprecon report acme.com --md report.md # write the report to a file
toprecon report acme.com --triage       # triage and de-dupe findings
toprecon report acme.com --suggest      # advisory next steps
```

Triage and suggestions require an `ANTHROPIC_API_KEY`. The full report works
without one, falling back to a deterministic template. The model only ever sees a
**redacted** summary: secret and credential values are withheld; it receives
finding categories, hosts and counts, never the sensitive material.

### exploit

List validation candidates, or run **read-only safe proof-of-concept** behind a
separate, stronger authorization.

```bash
toprecon exploit list acme.com     # read-only listing of candidates
toprecon exploit run acme.com      # gated safe PoC, per-item approval
```

`exploit run` enforces the same model as the GUI:

- A separate, stronger authorization: you type the exact phrase
  `AUTHORIZE EXPLOIT <APEX>` (or pass it with `--authorize "..."`), plus an
  attestation.
- Per-item human approval: for each candidate you choose approve, skip or quit.
- Safe proof-of-concept only: at most one read-only HTTP GET or a bare TCP
  connect per item, to confirm the finding is live. No payloads, no credentials,
  no data download.
- Hard blocks: destructive, disruptive, credentialed and exfiltration classes
  are never approvable and are shown as BLOCKED.

Run flags: `--authorize PHRASE` (skip the interactive phrase prompt),
`-y` / `--i-am-authorized` (skip the attestation prompt; the phrase is still
required), `--yes-all` (approve every safe-poc candidate without the per-item
prompt). Every authorization, approval and probe is written to the audit log.

### gui

```bash
toprecon gui
```

Launches the desktop app (equivalent to `python run.py`).

---

## What TOP RECON does

- **Recon.** WHOIS, DNS, certificate transparency, subdomain enumeration, host
  and service discovery, cloud buckets, code and secret leaks, breach and
  brand-impersonation exposure, all fused into one deduped entity graph with
  provenance and discovery depth.
- **Google dorks** (opt-in). A catalogue of dorks run through the official Google
  Custom Search API, classified by severity. Never scrapes and never bypasses a
  CAPTCHA.
- **Vulnerability intelligence.** CVE correlation off discovered services, plus
  Nuclei and testssl when active scanning is enabled, ranked by an exploitability
  score that fuses CISA KEV, EPSS and CVSS (KEV dominates).
- **Web-app depth.** Crawl, content and parameter discovery (katana, ffuf, arjun)
  and targeted checks (dalfox), feeding richer URLs and endpoints straight back
  into the vulnerability layer.
- **App recon.** Seed a mobile app (APK or IPA) or a desktop binary, statically
  extract endpoints and secrets, and pivot the first-party endpoints back into
  the whole recon and vulnerability pipeline. Third-party SDK and analytics
  domains are filtered out of active scope.
- **Validation.** Each finding is assigned a confidence state (confirmed,
  probable, unconfirmed) from its provenance, with no new request to the target.
- **Gated safe proof-of-concept.** Confirm a finding is real without causing
  harm, behind a separate stronger authorization and per-item human approval,
  read-only only, with destructive and unauthorized classes hard-blocked.
- **AI analyst.** An LLM layer (Anthropic Claude) that triages and de-dupes
  findings, filters likely false positives, suggests what to run next, and writes
  the natural-language report. Advisory and human-in-the-loop: it never runs a
  scan or approves an exploit, and it only ever sees a redacted summary.
- **Reports and history.** Export to JSON, HTML, PDF and Markdown. Every scan is
  snapshotted, so you can diff a re-scan against the last one and, in the GUI,
  replay a scan step by step.

---

## API keys (optional)

No keys are required to get started. Around ten modules run out of the box
(crt.sh, CertSpotter, AnubisDB, HackerTarget, URLScan search, Wayback, passive
DNS, XposedOrNot, plus WHOIS and DNS). Key-gated sources light up when you add a
key; a source with no key shows "Needs Key" and is skipped.

Set keys with `toprecon keys set <id>`, or in the GUI keys dialog, or by copying
`config/.env.example` to `config/.env`. `config/.env` is git-ignored and no
secret is hardcoded.

| Source | Env var | Unlocks |
|---|---|---|
| Shodan | `SHODAN_API_KEY` | Open ports, services, banners, CVEs |
| VirusTotal | `VIRUSTOTAL_API_KEY` | IP and domain reputation and associations |
| Have I Been Pwned | `HIBP_API_KEY` | Breaches affecting the org domain |
| Hunter.io | `HUNTER_API_KEY` | Org email addresses and patterns |
| GitHub | `GITHUB_TOKEN` | Code search for exposed secrets and configs |
| URLScan.io | `URLSCAN_API_KEY` | Lookalike and suspicious URL scans |
| Censys | `CENSYS_API_ID`, `CENSYS_API_SECRET` | Hosts, services, certificates |
| ZoomEye | `ZOOMEYE_API_KEY` | Alternative host and service source |
| BuiltWith | `BUILTWITH_API_KEY` | Domain technology stack |
| DeHashed, LeakIX | `DEHASHED_API_KEY`, `LEAKIX_API_KEY` | Exposed credential data and leaks |
| CheckPhish | `CHECKPHISH_API_KEY` | Phishing verdict on lookalike domains |
| AbuseIPDB, OTX | `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | IP abuse reports and threat pulses |
| Google CSE | `GOOGLE_CSE_KEY`, `GOOGLE_CSE_CX` | Google dorks and the comparison view |
| Anthropic | `ANTHROPIC_API_KEY` | AI triage, next-step advice and reports |

You can also tune the engine with env vars: `TOPRECON_MAX_DEPTH`,
`TOPRECON_WORKERS`, `TOPRECON_RATE_PER_MIN`, `TOPRECON_DATA_DIR`, and
`TOPRECON_AI_MODEL` (defaults to `claude-opus-5`).

---

## Optional external tools

Some active, web-app and vulnerability modules shell out to command-line tools.
Any that are missing show "Not Installed" and are skipped. Run `toprecon doctor`
to see which are present and get an install hint for each missing one.

| Tool | Install hint |
|---|---|
| nmap | `apt`/`brew`/`choco install nmap` (or nmap.org/download) |
| httpx | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| subfinder | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| nuclei | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| katana | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| ffuf | `go install github.com/ffuf/ffuf/v2@latest` |
| dalfox | `go install github.com/hahwul/dalfox/v2@latest` |
| amass | `go install github.com/owasp-amass/amass/v4/...@master` (or `snap install amass`) |
| gitleaks | `brew install gitleaks` (or `go install github.com/gitleaks/gitleaks/v8@latest`) |
| arjun, dnstwist, sublist3r, s3scanner, theHarvester | `pipx install <tool>` |
| whatweb | `apt install whatweb` (or `gem install whatweb`) |
| testssl.sh | `git clone github.com/drwetter/testssl.sh` (or `brew install testssl`) |

---

## Architecture

```
core/         Entity model, dedup graph, transform registry, async pivot engine,
              rate limiter, attack-surface risk + MITRE recon mapping, dynamic
              authorized-scope registry (scope.py), gated-exploitation model
              (exploit.py), and the read-only safe prober (poc.py).
enrich/       Exploit intelligence: CISA KEV / EPSS / CVSS exploitability ranking.
transforms/   41 tool wrappers (one per module); each declares the entity types
              it consumes and produces so the engine auto-pivots. Includes dorks,
              vuln tools, web-app tools, and app-recon tools.
ai/           AI orchestrator: redacted digest builder, triage, next-step
              suggestions, and report generation over the Anthropic SDK.
gui/          PyQt6 dashboard: frameless shell and title bar, entity graph,
              module and queue panels, live feed, intelligence summary, risk /
              detail / timeline, Google-comparison view, dorks panel, validation
              and exploit panel, AI analyst panel, history and replay, keys dialog.
reports/      JSON / HTML / PDF / Markdown export.
config/       .env (API keys) + wordlists.
profiles/     Saved scans (history, diff-since-last-scan, replay).
audit/        Authorization attestations and run events.
cli.py        The cross-platform command-line interface.
run.py        The desktop app launcher.
```

### The pivot engine

Every finding is a typed **Entity**. Every tool is a **Transform** declaring its
`input_types` and `output_types`. When a transform emits a new entity, the engine
auto-queues it into every transform that accepts that type, deduping, tracking
provenance and discovery depth (Seed, Direct, Indirect, Pivoted, Deep),
rate-limiting globally and per source, and running everything concurrently
(asyncio, plus qasync in the GUI so it never blocks).

Passive modules run freely. Active modules (Nmap, httpx probing, katana, ffuf,
arjun, dalfox, nuclei, testssl) only run when active scanning was explicitly
authorized. Opt-in modules (Google dorks) only run when explicitly enabled.

---

## Using the desktop app

- **Keys** (title bar): enter or update API keys.
- **New recon** (title bar): switch to a new target without restarting. It
  reopens the authorization gate and, once you re-attest, resets the console and
  scans the new scope.
- **Pause / Resume**: halt and continue outgoing requests at any time.
- **Stop**: end the scan entirely.
- **Summary and export**: a full report (counts, exposures, top risks) exportable
  to JSON, HTML and PDF.
- **AI Analyst** tab: triage findings, get advisory next steps, and generate the
  report. Each action is an explicit click that sends only a redacted summary.
- **Validation and Exploit** tab: authorize exploitation, then approve safe PoCs
  per item.
- **History**: reload past scans, diff against the last scan, and replay a scan
  step by step.

### Reading the entity graph

- **Node colour** is the entity type; **node size** grows with risk and
  connectivity, so exposed, highly-connected assets stand out.
- A **solid edge** is a directly observed relationship; a **dashed edge** is an
  inferred or pivoted one. Edges are typed (resolves, exposes, runs, presents a
  cert, CNAME, MX, SAN, look-alike) with a direction.
- **Click a node** to trace and highlight its exposure path from the seed,
  dimming everything else. Click empty space to clear.
- The left **entity types** list filters the graph; **discovery depth** shows how
  far each finding is from the seed.

---

## Legal

Use only against assets you own or are explicitly authorized to test. Active
scanning and safe proof-of-concept each require their own explicit
authorization. All attestations are logged to `data/audit/`.
