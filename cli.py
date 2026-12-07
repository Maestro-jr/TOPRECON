#!/usr/bin/env python3
"""
TOP RECON command-line interface.

A cross-platform (Linux, macOS, Windows) terminal front end that drives the exact
same engine, transforms, scope, validation, gated-exploitation model, AI
orchestrator, reports and history store as the GUI. No Qt is required.

Run:  python cli.py --help

Every scan still passes the mandatory authorization gate: a scan will not start
until you attest that you own or are authorized to test the target, and that
attestation is written to the audit log, exactly as in the GUI.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import platform
import shutil
import sys
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

VERSION = "1.0"


# --------------------------------------------------------------------------- #
# Colour + banner (ASCII only, so it renders on every terminal incl. Windows).
# --------------------------------------------------------------------------- #
class Ink:
    RESET = "\033[0m"
    DIM = "\033[90m"
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLDRED = "\033[1;91m"
    BLUE = "\033[94m"
    BOLD = "\033[1m"

    SEV = {
        "critical": "\033[1;91m", "high": "\033[91m", "medium": "\033[93m",
        "low": "\033[92m", "info": "\033[90m",
    }
    STATUS = {
        "Idle": "\033[92m", "Queued": "\033[93m", "Running": "\033[96m",
        "Needs Key": "\033[93m", "Not Installed": "\033[90m",
        "Disabled": "\033[90m", "Ready": "\033[92m", "Error": "\033[91m",
    }

    enabled = True

    @classmethod
    def paint(cls, text: str, code: str) -> str:
        if not cls.enabled or not code:
            return text
        return f"{code}{text}{cls.RESET}"


def _enable_color(force_off: bool) -> None:
    if force_off or os.environ.get("NO_COLOR"):
        Ink.enabled = False
        return
    if not sys.stdout.isatty():
        Ink.enabled = False
        return
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            k.SetConsoleMode(k.GetStdHandle(-11), 7)
        except Exception:  # noqa: BLE001
            Ink.enabled = False


_BANNER = r"""
  _____ ___  ____    ____  _____ ____ ___  _   _
 |_   _/ _ \|  _ \  |  _ \| ____/ ___/ _ \| \ | |
   | || | | | |_) | | |_) |  _|| |  | | | |  \| |
   | || |_| |  __/  |  _ <| |__| |__| |_| | |\  |
   |_| \___/|_|     |_| \_\_____\____\___/|_| \_|
"""


def banner() -> None:
    print(Ink.paint(_BANNER, Ink.GREEN))
    tag = ("  authorized attack-surface reconnaissance  |  org infrastructure "
           f"only  |  v{VERSION}")
    print(Ink.paint(tag, Ink.DIM))
    print()


# --------------------------------------------------------------------------- #
# Small helpers.
# --------------------------------------------------------------------------- #
def _trunc(s: str, n: int) -> str:
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "."


def _die(msg: str, code: int = 2) -> "int":
    print(Ink.paint(f"[!] {msg}", Ink.RED), file=sys.stderr)
    return code


def _ok(msg: str) -> None:
    print(Ink.paint(f"[+] {msg}", Ink.GREEN))


def _info(msg: str) -> None:
    print(Ink.paint(f"[*] {msg}", Ink.CYAN))


def _settings(data_dir: str = ""):
    if data_dir:
        os.environ["TOPRECON_DATA_DIR"] = str(Path(data_dir).expanduser())
    from config.settings import Settings
    return Settings()


def _infer_type(target: str) -> str:
    p = Path(target)
    suf = p.suffix.lower()
    if suf in (".apk", ".ipa"):
        return "mobile"
    if suf in (".exe", ".msi", ".dmg", ".appimage", ".deb", ".asar"):
        return "desktop"
    return "domain"


def _rebuild_graph(data: dict):
    """Reconstruct a live EntityGraph from a saved snapshot dict so the exact
    same risk / report / AI code runs against history as against a live scan."""
    from core.graph import EntityGraph
    from core.entities import Entity, EntityType
    g = EntityGraph()
    gd = data.get("graph", {})
    for n in gd.get("nodes", []):
        try:
            e = Entity(etype=EntityType(n["type"]), value=n["value"],
                       depth=int(n.get("depth", 0)),
                       sources=set(n.get("sources", [])),
                       data=dict(n.get("data", {})))
            e.risk = n.get("risk")
            e.risk_reason = n.get("risk_reason", "")
            g.add_entity(e)
        except Exception:  # noqa: BLE001
            continue
    for ed in gd.get("edges", []):
        g.add_edge(ed.get("src"), ed.get("dst"),
                   ed.get("kind", "discovered"), ed.get("label", ""))
    seed = gd.get("seed")
    if seed and g.has(seed):
        g._seed_key = seed
    return g


# --------------------------------------------------------------------------- #
# Shared result rendering (used by scan, history show, exploit).
# --------------------------------------------------------------------------- #
def _print_breakdown(graph) -> None:
    from core.entities import ENTITY_META, EntityType
    counts = graph.counts_by_type()
    rows = [(ENTITY_META[t].label, counts[t]) for t in EntityType if counts.get(t)]
    if not rows:
        return
    print(Ink.paint("Entity breakdown", Ink.BOLD))
    width = max(len(r[0]) for r in rows)
    for label, n in rows:
        print(f"  {label.ljust(width)}  {Ink.paint(str(n), Ink.CYAN)}")
    print()


def _print_findings(findings, top: int = 0) -> None:
    from core.risk import summarize
    sev = summarize(findings)
    order = ("critical", "high", "medium", "low", "info")
    chips = "  ".join(
        Ink.paint(f"{s}:{sev.get(s, 0)}", Ink.SEV[s]) for s in order)
    print(Ink.paint("Attack-surface findings", Ink.BOLD) + f"   {chips}")
    if not findings:
        print(Ink.paint("  no risks flagged.", Ink.DIM))
        print()
        return
    shown = findings[:top] if top else findings
    for f in shown:
        tag = Ink.paint(f.severity.upper().ljust(8), Ink.SEV.get(f.severity, ""))
        cat = _trunc(f.category, 30).ljust(30)
        ent = Ink.paint(_trunc(f.entity_value, 34).ljust(34), Ink.DIM)
        print(f"  {tag} {cat} {ent} {_trunc(f.detail, 48)}")
    if top and len(findings) > top:
        print(Ink.paint(f"  ... {len(findings) - top} more "
                        "(use --top 0 to show all).", Ink.DIM))
    print()


# --------------------------------------------------------------------------- #
# Live reporter for a running scan.
# --------------------------------------------------------------------------- #
class Reporter:
    def __init__(self, quiet: bool, verbose: bool) -> None:
        self.quiet = quiet
        self.verbose = verbose
        self.tty = sys.stderr.isatty()
        self._status = ""
        self._last_plain = 0.0
        self.dorks = 0

    def _clear(self) -> None:
        if self._status and self.tty:
            sys.stderr.write("\r" + " " * len(self._status) + "\r")
            sys.stderr.flush()
            self._status = ""

    def line(self, text: str) -> None:
        self._clear()
        print(text)

    def status(self, s: dict) -> None:
        if self.quiet:
            return
        msg = (f"  scanning   entities {s.get('entities', 0):>4}   "
               f"req {s.get('requests', 0):>5}   "
               f"depth {s.get('depth_reached', 0)}/{s.get('max_depth', 4)}   "
               f"pending {s.get('pending', 0):>3}   "
               f"{int(s.get('elapsed', 0))}s")
        if self.tty:
            pad = max(0, len(self._status) - len(msg))
            sys.stderr.write("\r" + Ink.paint(msg, Ink.DIM) + " " * pad)
            sys.stderr.flush()
            self._status = msg
        else:
            now = time.time()
            if now - self._last_plain > 2.0:
                self._last_plain = now
                print(msg.strip())

    def event(self, ev) -> None:
        from core.events import EventType
        from core.entities import ENTITY_META
        k = ev.kind
        if k == EventType.STATS:
            self.status(ev.payload)
        elif k == EventType.STATE:
            if ev.text in ("DONE", "IDLE"):
                self._clear()
        elif k == EventType.DORK:
            p = ev.payload or {}
            if p.get("found"):
                self.dorks += 1
                sev = str(p.get("severity", "info"))
                self.line("  " + Ink.paint(f"[dork:{sev}]", Ink.SEV.get(sev, "")) +
                          f" {p.get('category', '')}  "
                          f"{len(p.get('hits', []))} hit(s)")
        elif k == EventType.ENTITY_ADDED and self.verbose:
            e = ev.entity
            if e is not None:
                short = ENTITY_META[e.etype].short
                self.line("  " + Ink.paint(f"[+{short}]", Ink.GREEN) + f" {e.value}")
        elif k == EventType.LOG:
            if ev.level == "error":
                self.line("  " + Ink.paint(f"[!] {ev.text}", Ink.RED))
            elif self.verbose and ev.level in ("warn", "pivot", "discovery", "info"):
                self.line("  " + Ink.paint(ev.text, Ink.DIM))


# --------------------------------------------------------------------------- #
# Authorization (the mandatory gate, in the terminal).
# --------------------------------------------------------------------------- #
def _attest(target: str, apex: str, active: bool, assume_yes: bool,
            note: str, settings) -> bool:
    from audit.attestation import record_attestation, record_event
    print(Ink.paint("Authorization gate", Ink.BOLD))
    print("  This tool maps an organization's OWN external attack surface.")
    print("  You must own the target or hold written authorization to test it.")
    print(f"  Target: {Ink.paint(target, Ink.CYAN)}    scope apex: "
          f"{Ink.paint(apex, Ink.CYAN)}")
    if active:
        print(Ink.paint("  Active scanning is requested: modules will directly "
                        "touch the target.", Ink.YELLOW))
    if not assume_yes:
        if not sys.stdin.isatty():
            _die("no terminal to attest on. Re-run with --i-am-authorized once "
                 "you hold authorization.")
            return False
        try:
            ans = input("  Type YES to attest you are authorized: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if ans.lower() not in ("yes", "y"):
            _die("authorization declined.")
            return False
        if active:
            ans2 = input("  Type ACTIVE to confirm active scanning: ").strip()
            if ans2.lower() != "active":
                _die("active scanning not confirmed.")
                return False
    record_attestation(settings.audit_dir, target, note, active)
    record_event(settings.audit_dir, "scan_start",
                 f"active={active} cli", target)
    _ok(f"attestation logged to {settings.audit_dir / 'authorizations.jsonl'}")
    print()
    return True


# --------------------------------------------------------------------------- #
# Commands.
# --------------------------------------------------------------------------- #
def cmd_scan(a) -> int:
    from core.entities import EntityType
    from core.scope import apex_domain, is_valid_domain
    from transforms import build_registry
    from core.engine import PivotEngine
    from core.risk import analyze

    settings = _settings(a.data_dir)
    stype = a.type or _infer_type(a.target)

    if stype == "domain":
        if not is_valid_domain(a.target):
            return _die(f"'{a.target}' is not a valid domain. For an app, pass "
                        "--type mobile|desktop with a file path.")
        apex = apex_domain(a.target)
        seed_type = EntityType.DOMAIN
    else:
        if not Path(a.target).expanduser().exists():
            return _die(f"file not found: {a.target}")
        apex = Path(a.target).stem.lower()
        seed_type = (EntityType.MOBILE_APP if stype == "mobile"
                     else EntityType.DESKTOP_APP)

    scope_domains = [d.strip() for d in (a.scope or "").split(",") if d.strip()]

    if not a.no_banner and not a.quiet:
        banner()
    if not _attest(a.target, apex, a.active, a.i_am_authorized, a.note, settings):
        return 1

    if a.depth is not None:
        settings.max_depth = int(a.depth)

    registry = build_registry()
    _info(f"{len(registry)} transforms loaded   "
          f"active={'on' if a.active else 'off'}   "
          f"dorks={'on' if a.dorks else 'off'}   depth={settings.max_depth}")
    if a.dorks and not settings.has_key("google_cse"):
        print(Ink.paint("  note: Google dorks need GOOGLE_CSE_KEY + GOOGLE_CSE_CX "
                        "(see 'keys set'). Skipped without them.", Ink.YELLOW))
    print()

    rep = Reporter(a.quiet, a.verbose)
    engine = PivotEngine(registry, settings, rep.event)

    async def _drive() -> None:
        try:
            await engine.run(a.target, seed_type, active_enabled=a.active,
                             dork_enabled=a.dorks, scope_domains=scope_domains,
                             max_depth=settings.max_depth)
        finally:
            try:
                from transforms.common import close_http
                await close_http()
            except Exception:  # noqa: BLE001
                pass

    try:
        asyncio.run(_drive())
    except KeyboardInterrupt:
        engine.stop()
        rep._clear()
        print(Ink.paint("\n[!] interrupted by user.", Ink.YELLOW))

    rep._clear()
    s = engine.stats()
    print()
    _ok(f"scan complete   {s['entities']} entities   {s['edges']} edges   "
        f"{s['requests']} requests   {int(s['elapsed'])}s")
    if rep.dorks:
        _info(f"{rep.dorks} dork finding(s)")
    print()

    graph = engine.graph
    findings = analyze(graph.entities())
    _print_breakdown(graph)
    _print_findings(findings, top=a.top)

    meta = {"target": a.target, "apex": apex, "scope_note": a.note,
            "active_scan": a.active}

    # Diff against the previous snapshot for this apex (before saving the new one).
    if a.diff:
        _diff_current(settings, apex, graph)

    # Save to history.
    if not a.no_save:
        try:
            from profiles import store
            from audit.attestation import record_event
            path = store.save_snapshot(settings.profiles_dir, apex, graph, meta)
            record_event(settings.audit_dir, "scan_complete",
                         f"{len(graph)} entities cli", a.target)
            _info(f"saved to history: {path}")
        except Exception as exc:  # noqa: BLE001
            print(_die(f"could not save history: {exc}"), file=sys.stderr)

    # Exploit candidate listing (read-only; execution stays interactive in GUI).
    if a.show_exploits:
        _print_exploits(apex, findings)

    # Exports.
    _run_exports(a, graph, meta, findings, settings)
    return 0


def _diff_current(settings, apex: str, graph) -> None:
    from profiles import store
    prev = store.previous_snapshot(settings.profiles_dir, apex)
    if not prev:
        _info("no previous snapshot for this apex to diff against.")
        print()
        return
    d = store.diff_against(prev, graph)
    print(Ink.paint(f"Diff vs {d['prev_ts']}   "
                    f"{d['prev_count']} -> {d['cur_count']} entities", Ink.BOLD))
    for e in d["new_entities"][:40]:
        print("  " + Ink.paint("+ new", Ink.GREEN) + f"  {e.value}")
    for key in d["removed"][:20]:
        print("  " + Ink.paint("- gone", Ink.DIM) + f" {key}")
    if not d["new"] and not d["removed"]:
        print(Ink.paint("  no change since last scan.", Ink.DIM))
    print()


def _print_exploits(apex: str, findings) -> None:
    from core.exploit import ApprovalQueue
    q = ApprovalQueue()
    for f in findings:
        q.propose(finding_key=f.entity_key, target=apex, location=f.entity_value,
                  title=f.category, severity=f.severity, category=f.category,
                  detail=f.detail)
    items = q.items()
    if not items:
        return
    allowed = [c for c in items if c.allowed]
    blocked = [c for c in items if not c.allowed]
    print(Ink.paint("Exploit candidates (validation queue)", Ink.BOLD) +
          f"   safe-poc:{len(allowed)}  blocked:{len(blocked)}")
    for c in allowed:
        tag = Ink.paint(c.severity.upper().ljust(8), Ink.SEV.get(c.severity, ""))
        print(f"  {tag} {_trunc(c.title, 28).ljust(28)} "
              f"{Ink.paint(_trunc(c.location, 30).ljust(30), Ink.DIM)} {c.action}")
    for c in blocked:
        print("  " + Ink.paint("BLOCKED ", Ink.RED) +
              f"{_trunc(c.title, 28).ljust(28)} "
              f"{Ink.paint(_trunc(c.location, 30).ljust(30), Ink.DIM)} {c.rationale}")
    print(Ink.paint("  Safe proof-of-concept runs are performed in the GUI with a "
                    "separate exploit authorization and per-item approval.", Ink.DIM))
    print()


def _run_exports(a, graph, meta, findings, settings) -> None:
    from reports import exporter
    did = False
    outdir = Path(a.output).expanduser() if a.output else None
    if outdir:
        outdir.mkdir(parents=True, exist_ok=True)

    def _dest(flag, ext):
        if flag:
            return Path(flag).expanduser()
        if outdir:
            return outdir / f"{meta['apex']}_recon.{ext}"
        return None

    j = _dest(a.json, "json")
    if j:
        exporter.export_json(graph, j, meta); _ok(f"json: {j}"); did = True
    h = _dest(a.html, "html")
    if h:
        exporter.export_html(graph, h, meta); _ok(f"html: {h}"); did = True
    p = _dest(a.pdf, "pdf")
    if p:
        out, is_pdf = exporter.export_pdf(graph, p, meta)
        _ok(f"{'pdf' if is_pdf else 'html (no pdf engine)'}: {out}"); did = True
    if a.report or a.md or outdir:
        md_path = _dest(a.md, "md") or (outdir / f"{meta['apex']}_ai_report.md"
                                        if outdir else None)
        if a.report or md_path:
            _info("generating report (AI when ANTHROPIC_API_KEY is set, else "
                  "template)...")
            from ai.orchestrator import Orchestrator
            text = Orchestrator(settings).report_markdown(graph, findings, meta)
            if md_path:
                exporter.export_markdown(text, md_path); _ok(f"report: {md_path}")
            else:
                print("\n" + text)
            did = True
    if not did and not a.report:
        pass


def cmd_modules(a) -> int:
    from transforms import build_registry
    settings = _settings(a.data_dir)
    reg = build_registry()
    rows = []
    for t in reg.all():
        st = t.availability(settings)
        rows.append((t.display, t.category, st, t.active, t.opt_in, t.name))
    if a.available:
        rows = [r for r in rows if r[2] == "Idle"]
    if a.active:
        rows = [r for r in rows if r[3]]
    if a.missing:
        rows = [r for r in rows if r[2] in ("Not Installed", "Needs Key")]
    rows.sort(key=lambda r: (r[1], r[0]))
    print(Ink.paint(f"Transforms ({len(rows)} shown of {len(reg)})", Ink.BOLD))
    cat = None
    for display, category, st, active, opt_in, name in rows:
        if category != cat:
            cat = category
            print(Ink.paint(f"\n  {category}", Ink.CYAN))
        flags = []
        if active:
            flags.append("active")
        if opt_in:
            flags.append("opt-in")
        fl = Ink.paint(" [" + ",".join(flags) + "]", Ink.DIM) if flags else ""
        badge = Ink.paint(st.ljust(13), Ink.STATUS.get(st, ""))
        print(f"    {badge} {display}{fl}")
    print()
    return 0


def cmd_keys(a) -> int:
    from config.settings import KEY_ENV
    settings = _settings(a.data_dir)
    if a.action == "list":
        print(Ink.paint("API keys", Ink.BOLD))
        width = max(len(k) for k in KEY_ENV)
        for kid, env in KEY_ENV.items():
            val = settings.get_key(kid)
            if val:
                shown = Ink.paint("set", Ink.GREEN) + Ink.paint(
                    f"  ...{val[-4:]}" if len(val) > 4 else "", Ink.DIM)
            else:
                shown = Ink.paint("unset", Ink.DIM)
            print(f"  {kid.ljust(width)}  {env.ljust(18)}  {shown}")
        print()
        return 0
    if a.name not in KEY_ENV:
        return _die(f"unknown key '{a.name}'. Valid: {', '.join(KEY_ENV)}")
    if a.action == "unset":
        settings.persist_keys({a.name: ""})
        _ok(f"cleared {a.name}")
        return 0
    # set
    value = a.value
    if value is None:
        try:
            value = getpass.getpass(f"  paste value for {a.name}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
    settings.persist_keys({a.name: value})
    _ok(f"saved {a.name} to {settings.env_path}")
    return 0


# Concise, cross-platform install hints for the optional offensive tools.
_TOOL_HINTS = {
    "nmap": "apt/brew/choco install nmap  (or nmap.org/download)",
    "httpx": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
    "dalfox": "go install github.com/hahwul/dalfox/v2@latest",
    "amass": "go install github.com/owasp-amass/amass/v4/...@master  (or snap install amass)",
    "gitleaks": "brew install gitleaks  (or go install github.com/gitleaks/gitleaks/v8@latest)",
    "arjun": "pipx install arjun",
    "dnstwist": "pipx install dnstwist",
    "sublist3r": "pipx install sublist3r",
    "s3scanner": "pipx install s3scanner",
    "theHarvester": "pipx install theHarvester",
    "whatweb": "apt install whatweb  (or gem install whatweb)",
    "testssl.sh": "git clone github.com/drwetter/testssl.sh  (or brew install testssl)",
    "testssl": "git clone github.com/drwetter/testssl.sh  (or brew install testssl)",
}


def cmd_doctor(a) -> int:
    from transforms import build_registry
    from ai.orchestrator import Orchestrator
    from config.settings import KEY_ENV
    settings = _settings(a.data_dir)
    print(Ink.paint("Environment", Ink.BOLD))
    print(f"  python    {platform.python_version()}  ({platform.system()} "
          f"{platform.machine()})")
    print(f"  data dir  {settings.audit_dir.parent}")
    print()

    print(Ink.paint("Python packages", Ink.BOLD))
    pkgs = [("PyQt6", "GUI"), ("qasync", "GUI async loop"),
            ("networkx", "graph"), ("httpx", "http"), ("dns", "DNS (dnspython)"),
            ("whois", "whois"), ("shodan", "Shodan"), ("reportlab", "PDF export"),
            ("dotenv", ".env"), ("anthropic", "AI orchestrator")]
    import importlib.util
    for mod, why in pkgs:
        have = importlib.util.find_spec(mod) is not None
        badge = (Ink.paint("present", Ink.GREEN) if have
                 else Ink.paint("missing", Ink.YELLOW))
        print(f"  {badge}  {mod.ljust(12)} {Ink.paint(why, Ink.DIM)}")
    print()

    print(Ink.paint("External tools on PATH", Ink.BOLD) +
          Ink.paint("  (optional; unlock active / web-app / vuln modules)", Ink.DIM))
    bins = sorted({t.requires_bin for t in build_registry().all() if t.requires_bin})
    if not bins:
        print(Ink.paint("  none required by loaded transforms.", Ink.DIM))
    for b in bins:
        have = shutil.which(b) is not None
        if have:
            print(f"  {Ink.paint('found  ', Ink.GREEN)}  {b}")
        else:
            hint = _TOOL_HINTS.get(b, "see the tool's project page")
            print(f"  {Ink.paint('missing', Ink.YELLOW)}  {b.ljust(12)} "
                  f"{Ink.paint('install: ' + hint, Ink.DIM)}")
    print()

    have_keys = sum(1 for k in KEY_ENV if settings.has_key(k))
    print(Ink.paint("Keys + AI", Ink.BOLD))
    print(f"  {have_keys}/{len(KEY_ENV)} API keys set   "
          f"(run 'toprecon keys list')")
    ai_st = Orchestrator(settings).status()
    print(f"  AI orchestrator: {Ink.paint(ai_st, Ink.STATUS.get(ai_st, ''))}")
    print()
    return 0


def cmd_history(a) -> int:
    from profiles import store
    settings = _settings(a.data_dir)
    if a.action == "list":
        snaps = store.list_snapshots(settings.profiles_dir, a.apex)
        if not snaps:
            _info(f"no snapshots for {a.apex}.")
            return 0
        print(Ink.paint(f"History for {a.apex}", Ink.BOLD))
        for s in snaps:
            print(f"  {s['ts']}   {str(s['entities']).rjust(5)} entities   "
                  f"{Ink.paint(s['path'], Ink.DIM)}")
        print()
        return 0
    if a.action == "show":
        path = _resolve_snapshot(settings, a.target)
        if not path:
            return _die("snapshot not found.")
        data = store.load_snapshot(path)
        graph = _rebuild_graph(data)
        from core.risk import analyze
        print(Ink.paint(f"Snapshot {data.get('ts', '?')}   apex "
                        f"{data.get('apex', '?')}", Ink.BOLD))
        print()
        _print_breakdown(graph)
        _print_findings(analyze(graph.entities()), top=a.top)
        return 0
    if a.action == "diff":
        snaps = store.list_snapshots(settings.profiles_dir, a.apex)
        if len(snaps) < 2:
            return _die("need at least two snapshots to diff.")
        cur = _rebuild_graph(store.load_snapshot(snaps[0]["path"]))
        prev = store.load_snapshot(snaps[1]["path"])
        d = store.diff_against(prev, cur)
        print(Ink.paint(f"Diff {d['prev_ts']} -> {snaps[0]['ts']}   "
                        f"{d['prev_count']} to {d['cur_count']} entities", Ink.BOLD))
        for e in d["new_entities"]:
            print("  " + Ink.paint("+ new", Ink.GREEN) + f"  {e.value}")
        for key in d["removed"]:
            print("  " + Ink.paint("- gone", Ink.DIM) + f" {key}")
        print()
        return 0
    return _die("unknown history action.")


def _resolve_snapshot(settings, target: str):
    """A snapshot target is either a path to a .json, or an apex (uses newest)."""
    p = Path(target).expanduser()
    if p.exists():
        return str(p)
    from profiles import store
    snaps = store.list_snapshots(settings.profiles_dir, target)
    return snaps[0]["path"] if snaps else None


def cmd_report(a) -> int:
    from profiles import store
    from core.risk import analyze
    from ai.orchestrator import Orchestrator
    settings = _settings(a.data_dir)
    path = _resolve_snapshot(settings, a.snapshot)
    if not path:
        return _die(f"no snapshot for '{a.snapshot}'.")
    data = store.load_snapshot(path)
    graph = _rebuild_graph(data)
    findings = analyze(graph.entities())
    meta = data.get("meta") or {"target": data.get("apex", "?"),
                                "apex": data.get("apex", "?")}
    orc = Orchestrator(settings)
    _info(f"AI orchestrator: {orc.status()}   model {orc.model}")
    if a.triage:
        text = orc.triage_markdown(graph, findings, meta)
    elif a.suggest:
        text = orc.suggest_markdown(graph, findings, meta)
    else:
        text = orc.report_markdown(graph, findings, meta)
    if a.md:
        from reports import exporter
        exporter.export_markdown(text, Path(a.md).expanduser())
        _ok(f"saved {a.md}")
    else:
        print("\n" + text)
    return 0


def cmd_exploit(a) -> int:
    return _exploit_run(a) if a.action == "run" else _exploit_list(a)


def _exploit_list(a) -> int:
    from profiles import store
    from core.risk import analyze
    settings = _settings(a.data_dir)
    path = _resolve_snapshot(settings, a.snapshot)
    if not path:
        return _die(f"no snapshot for '{a.snapshot}'.")
    data = store.load_snapshot(path)
    graph = _rebuild_graph(data)
    _print_exploits(data.get("apex", "?"), analyze(graph.entities()))
    return 0


def _exploit_run(a) -> int:
    """Approve and run read-only safe PoCs. Gated by a separate, stronger
    authorization (a typed phrase) plus per-item human approval, exactly like the
    GUI. Only non-destructive read-only confirmation ever runs; destructive,
    credentialed or exfiltration classes are hard-blocked and never approvable."""
    from profiles import store
    from core.risk import analyze
    from core.exploit import ApprovalQueue, ExploitAuthorization, CandidateState
    from core.poc import safe_probe
    from audit.attestation import record_event

    settings = _settings(a.data_dir)
    path = _resolve_snapshot(settings, a.snapshot)
    if not path:
        return _die(f"no snapshot for '{a.snapshot}'.")
    data = store.load_snapshot(path)
    graph = _rebuild_graph(data)
    apex = data.get("apex", "?")

    q = ApprovalQueue()
    for f in analyze(graph.entities()):
        q.propose(finding_key=f.entity_key, target=apex, location=f.entity_value,
                  title=f.category, severity=f.severity, category=f.category,
                  detail=f.detail)
    allowed = [c for c in q.items()
               if c.allowed and c.state == CandidateState.PROPOSED]
    blocked = [c for c in q.items() if not c.allowed]
    if not allowed and not blocked:
        _info("no candidates in this snapshot.")
        return 0

    # -- strong, separate authorization (typed phrase) ----------------------
    phrase = ExploitAuthorization.phrase_for(apex)
    print(Ink.paint("Exploit authorization (separate, stronger gate)", Ink.BOLDRED))
    print("  Safe proof-of-concept only: one read-only GET or TCP connect per item.")
    print("  Destructive, credentialed and exfiltration classes are hard-blocked.")
    print(f"  safe-poc candidates: {len(allowed)}   hard-blocked: {len(blocked)}")
    provided = (a.authorize or "").strip()
    if provided:
        if provided != phrase:
            return _die(f"authorization phrase mismatch. Expected exactly: {phrase}")
    else:
        if not sys.stdin.isatty():
            return _die("exploit run needs the typed authorization phrase. Re-run "
                        f'with --authorize "{phrase}"')
        print(f"  Type this phrase to authorize:  {Ink.paint(phrase, Ink.YELLOW)}")
        try:
            if input("  phrase: ").strip() != phrase:
                return _die("phrase did not match.")
            if not a.i_am_authorized and input(
                    "  Type YES to attest written authorization: "
                    ).strip().lower() not in ("yes", "y"):
                return _die("attestation declined.")
        except (EOFError, KeyboardInterrupt):
            print()
            return 1

    operator = _operator()
    q.authorize(ExploitAuthorization(scope=apex, operator=operator))
    record_event(settings.audit_dir, "exploit_authorized",
                 f"operator={operator} cli", apex)

    # -- per-item approval --------------------------------------------------
    approved = []
    interactive = sys.stdin.isatty() and not a.yes_all
    for c in allowed:
        if interactive:
            tag = Ink.paint(c.severity.upper(), Ink.SEV.get(c.severity, ""))
            print(f"\n  [{tag}] {c.title}  {Ink.paint(c.location, Ink.DIM)}")
            print(f"        {c.action}")
            try:
                d = input("  [a]pprove & run / [s]kip / [q]uit: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print()
                d = "q"
            if d in ("q", "quit"):
                break
            if d not in ("a", "approve"):
                continue
        ok, msg = q.approve(c.id, operator)
        if not ok:
            print(_die(f"cannot approve {c.title}: {msg}"), file=sys.stderr)
            continue
        record_event(settings.audit_dir, "exploit_approved",
                     f"{c.title} @ {c.location}", apex)
        approved.append(c)

    for c in blocked:
        print("  " + Ink.paint("BLOCKED", Ink.RED) + f" {c.title}  {c.rationale}")
    if not approved:
        _info("nothing approved; no proof-of-concept run.")
        return 0

    async def _run() -> None:
        try:
            for c in approved:
                ev = await safe_probe(c.location)
                q.mark_executed(c.id, ev)
                record_event(settings.audit_dir, "exploit_poc_run",
                             f"{c.title} @ {c.location} :: {ev[:120]}", apex)
                col = Ink.GREEN if ev.startswith("CONFIRMED") else Ink.YELLOW
                print("  " + Ink.paint("[poc]", col) + f" {c.title}  "
                      f"{Ink.paint(c.location, Ink.DIM)}  {ev}")
        finally:
            try:
                from transforms.common import close_http
                await close_http()
            except Exception:  # noqa: BLE001
                pass

    print(Ink.paint("\nRunning safe proof-of-concept probes (read-only)", Ink.BOLD))
    asyncio.run(_run())
    _ok(f"{len(approved)} safe PoC(s) executed and logged to the audit trail.")
    return 0


def _operator() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "operator"


def cmd_gui(a) -> int:
    _info("launching the TOP RECON desktop app...")
    from gui.app import main as gui_main
    return gui_main()


# --------------------------------------------------------------------------- #
# Argument parser.
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="toprecon",
        description="TOP RECON, authorized attack-surface reconnaissance, "
                    "from the command line.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  toprecon scan acme.com\n"
               "  toprecon scan acme.com --active --dorks --depth 3 -o out/\n"
               "  toprecon scan app.apk --type mobile --scope acme.com\n"
               "  toprecon modules --available\n"
               "  toprecon keys set anthropic\n"
               "  toprecon doctor\n"
               "  toprecon history list acme.com\n"
               "  toprecon report acme.com --md report.md\n"
               "  toprecon exploit list acme.com\n"
               "  toprecon exploit run acme.com\n")
    p.add_argument("--version", action="version", version=f"TOP RECON {VERSION}")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("--data-dir", default="", metavar="PATH",
                   help="override the data directory (audit, history, reports)")
    sub = p.add_subparsers(dest="cmd", required=True)

    # scan
    s = sub.add_parser("scan", help="run a full recon scan on a target",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("target", help="a domain, or an app file with --type")
    s.add_argument("-t", "--type", choices=["domain", "mobile", "desktop"],
                   help="seed type (auto-detected from a file extension if omitted)")
    s.add_argument("--active", action="store_true",
                   help="enable active modules that directly touch the target")
    s.add_argument("--dorks", action="store_true",
                   help="enable Google dorks (needs GOOGLE_CSE_KEY + GOOGLE_CSE_CX)")
    s.add_argument("--depth", type=int, metavar="N", help="max pivot depth (0 to 4)")
    s.add_argument("--scope", metavar="D1,D2",
                   help="extra authorized apex domains (app mode)")
    s.add_argument("--note", default="", help="scope note recorded in the audit log")
    s.add_argument("-y", "--i-am-authorized", action="store_true",
                   help="attest authorization non-interactively (also confirms "
                        "active scanning when --active is set)")
    s.add_argument("--top", type=int, default=25, metavar="N",
                   help="show the top N findings (0 for all; default 25)")
    s.add_argument("--diff", action="store_true",
                   help="diff against the previous snapshot for this apex")
    s.add_argument("--show-exploits", action="store_true",
                   help="list validation / exploit candidates (read-only)")
    s.add_argument("--no-save", action="store_true",
                   help="do not save this scan to history")
    s.add_argument("--no-banner", action="store_true", help="skip the ascii banner")
    s.add_argument("-o", "--output", metavar="DIR",
                   help="write json + html + markdown report into DIR")
    s.add_argument("--json", metavar="FILE", help="export the graph as JSON")
    s.add_argument("--html", metavar="FILE", help="export an HTML report")
    s.add_argument("--pdf", metavar="FILE", help="export a PDF report")
    s.add_argument("--md", metavar="FILE", help="write the report as Markdown")
    s.add_argument("--report", action="store_true",
                   help="generate the report to stdout (AI when keyed, else template)")
    s.add_argument("-q", "--quiet", action="store_true", help="minimal output")
    s.add_argument("-v", "--verbose", action="store_true",
                   help="stream every discovery and pivot")
    s.set_defaults(func=cmd_scan)

    # modules
    m = sub.add_parser("modules", help="list transforms and their availability")
    m.add_argument("--available", action="store_true", help="only ready modules")
    m.add_argument("--active", action="store_true", help="only active modules")
    m.add_argument("--missing", action="store_true",
                   help="only modules needing a key or a binary")
    m.set_defaults(func=cmd_modules)

    # keys
    k = sub.add_parser("keys", help="view or set API keys")
    ksub = k.add_subparsers(dest="action", required=True)
    ksub.add_parser("list", help="show which keys are set")
    kset = ksub.add_parser("set", help="set a key (prompts if no value given)")
    kset.add_argument("name", help="key id, e.g. shodan, anthropic, google_cse")
    kset.add_argument("value", nargs="?", help="the secret (omit to be prompted)")
    kun = ksub.add_parser("unset", help="clear a key")
    kun.add_argument("name")
    k.set_defaults(func=cmd_keys)

    # doctor
    d = sub.add_parser("doctor", help="check packages, tools, keys and AI status")
    d.set_defaults(func=cmd_doctor)

    # history
    h = sub.add_parser("history", help="browse saved scan history")
    hsub = h.add_subparsers(dest="action", required=True)
    hl = hsub.add_parser("list", help="list snapshots for an apex")
    hl.add_argument("apex")
    hs = hsub.add_parser("show", help="summarize a snapshot (path or apex)")
    hs.add_argument("target")
    hs.add_argument("--top", type=int, default=25, metavar="N")
    hd = hsub.add_parser("diff", help="diff the two newest snapshots for an apex")
    hd.add_argument("apex")
    h.set_defaults(func=cmd_history)

    # report (AI orchestrator on a snapshot)
    r = sub.add_parser("report", help="AI triage / suggestions / report from history")
    r.add_argument("snapshot", help="snapshot path, or an apex (uses the newest)")
    r.add_argument("--triage", action="store_true", help="triage and de-dupe findings")
    r.add_argument("--suggest", action="store_true", help="suggest next steps")
    r.add_argument("--md", metavar="FILE", help="write the output to a Markdown file")
    r.set_defaults(func=cmd_report)

    # exploit (list candidates, or run gated safe PoCs)
    e = sub.add_parser("exploit",
                       help="list or run read-only safe PoCs from a snapshot")
    esub = e.add_subparsers(dest="action", required=True)
    el = esub.add_parser("list", help="list validation / safe-poc candidates")
    el.add_argument("snapshot", help="snapshot path, or an apex (uses the newest)")
    er = esub.add_parser("run",
                         help="approve and run read-only safe PoCs (strong auth)")
    er.add_argument("snapshot", help="snapshot path, or an apex (uses the newest)")
    er.add_argument("--authorize", metavar="PHRASE",
                    help='the exact phrase: AUTHORIZE EXPLOIT <APEX>')
    er.add_argument("-y", "--i-am-authorized", action="store_true",
                    help="skip the attestation prompt (the phrase is still required)")
    er.add_argument("--yes-all", action="store_true",
                    help="approve every safe-poc candidate (no per-item prompt)")
    e.set_defaults(func=cmd_exploit)

    # gui
    g = sub.add_parser("gui", help="launch the desktop app")
    g.set_defaults(func=cmd_gui)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    _enable_color(a.no_color)
    try:
        return a.func(a) or 0
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    sys.exit(main())
