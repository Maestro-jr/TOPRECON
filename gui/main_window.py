"""
TOP RECON shell, built on the desktop UI kit.

A frameless window with the native Windows frame restored (snap, edge resize,
shadow), a collapsible nav rail, and the screens as stacked pages: Home, Recon
(the live workspace), Risk, Dorks, Validation, AI analyst, Reports and Settings.
One ground colour, side bands separated by a tone step, geometric icons, the one
accent spent on the primary action and the active nav item. The async pivot
engine and all of its wiring are unchanged; only the presentation is new.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime
from typing import List, Optional

from PyQt6.QtCore import (Qt, QTimer, QSize, QEvent, QPropertyAnimation,
                          QParallelAnimationGroup, QEasingCurve)
from PyQt6.QtWidgets import (QWidget, QFrame, QLabel, QPushButton, QVBoxLayout,
                             QHBoxLayout, QStackedWidget, QScrollArea, QMenu,
                             QFileDialog, QButtonGroup, QTextBrowser, QGraphicsView)

from gui import theme
from gui import uikit as uik
from gui import uikit_icons as icons
from gui.winframe import WindowsFrame, IS_WINDOWS
from gui.signals import EngineBridge
from gui.widgets.entity_graph import EntityGraphView
from gui.widgets.common import MetricTile
from gui.panels.left_panels import (InputSeedPanel, EntityTypesPanel,
                                     DiscoveryDepthPanel, LiveFeedPanel)
from gui.panels.right_panels import (ActiveModulesPanel, PivotQueuePanel,
                                     RecentDiscoveriesPanel)
from gui.panels.summary import IntelligenceSummaryPanel
from gui.panels.risk import RiskPanel
from gui.panels.detail import EntityDetailPanel
from gui.panels.google_compare import GoogleComparePanel
from gui.panels.dorks_panel import DorksPanel

from core.engine import PivotEngine, EngineState
from core.entities import EntityType, ENTITY_META
from core.exploit import ApprovalQueue
from ai.orchestrator import Orchestrator
from reports import exporter

try:
    import psutil
    _PSUTIL = True
except Exception:  # noqa: BLE001
    _PSUTIL = False

_RAIL_WIDE = 196
_RAIL_NARROW = 58
_TITLE_H = 46
APP_VERSION = "1.0"

_NAV = [
    ("Home", "home"),
    ("Recon", "network"),
    ("Risk", "alert"),
    ("Dorks", "search"),
    ("Validation", "shield"),
    ("AI analyst", "gauge"),
    ("Reports", "reports"),
    ("Settings", "settings"),
]
_PAGE = {name.split()[0].lower(): i for i, (name, _ic) in enumerate(_NAV)}


class MainWindow(QWidget):
    def __init__(self, settings, registry, gate_result):
        super().__init__()
        self._settings = settings
        self._registry = registry
        self._gate = gate_result
        self._bridge = EngineBridge()
        self._engine = PivotEngine(registry, settings, self._bridge.dispatch)
        self._graph = self._engine.graph
        self._engine_task: Optional[asyncio.Task] = None
        self._last_findings: list = []
        self._queue = ApprovalQueue()
        self._ai = Orchestrator(settings)
        self._started_at = time.monotonic()
        self._collapsed = False
        self._nav: List[dict] = []
        self._focus_key: Optional[str] = None
        self._user_stopped = False
        self._last_graph_v = -1

        self.setObjectName("root")
        self.setWindowTitle("TOP RECON, authorized attack-surface reconnaissance")
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint)
        self.setMinimumSize(1100, 680)

        self._build_ui()
        self.setStyleSheet(theme.stylesheet())
        self._apply_initial_geometry()
        self._wire_signals()
        self._select_nav(0)
        self._refresh_banner()

        self._frame = WindowsFrame(self, _TITLE_H, self._max_btn)
        self._frame.install()

        self._sync_timer = QTimer(self); self._sync_timer.setInterval(450)
        self._sync_timer.timeout.connect(self._sync_ui); self._sync_timer.start()
        self._band_timer = QTimer(self); self._band_timer.setInterval(1500)
        self._band_timer.timeout.connect(self._update_band); self._band_timer.start()
        self._clock_timer = QTimer(self); self._clock_timer.setInterval(1000)
        self._clock_timer.timeout.connect(self._tick_clock); self._clock_timer.start()
        self._tick_clock()

    def _apply_initial_geometry(self) -> None:
        from PyQt6.QtGui import QGuiApplication
        w, h = 1360, 860
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            w = min(w, int(avail.width() * 0.92))
            h = min(h, int(avail.height() * 0.92))
            self.resize(w, h)
            self.move(avail.x() + (avail.width() - w) // 2,
                      avail.y() + (avail.height() - h) // 2)
        else:
            self.resize(w, h)

    # ================================================================= build
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0); root.setSpacing(0)
        root.addWidget(self._build_titlebar())

        body = QHBoxLayout(); body.setContentsMargins(0, 0, 0, 0); body.setSpacing(0)
        body.addWidget(self._build_rail())
        body.addWidget(self._build_pages(), 1)
        body_w = QWidget(); body_w.setLayout(body)
        root.addWidget(body_w, 1)
        root.addWidget(self._build_status_band())

    # ---- title bar ----
    def _build_titlebar(self) -> QFrame:
        bar = QFrame(); bar.setObjectName("titleBar"); bar.setFixedHeight(_TITLE_H)
        h = QHBoxLayout(bar); h.setContentsMargins(14, 0, 0, 0); h.setSpacing(10)
        h.addWidget(uik.ReconMark(26))
        name = QLabel("TOP RECON"); name.setObjectName("appName")
        h.addWidget(name)
        tag = QLabel("Authorized attack-surface reconnaissance")
        tag.setObjectName("appTag")
        h.addWidget(tag)
        h.addSpacing(12)
        self._scope_dot = uik.Dot(theme.ACCENT, 8)
        self._scope_lbl = uik.value("-", theme.ACCENT)
        h.addWidget(self._scope_dot, 0, Qt.AlignmentFlag.AlignVCenter)
        h.addWidget(self._scope_lbl)
        self._mode_lbl = uik.caption("", theme.TEXT_MUTED)
        h.addWidget(self._mode_lbl)
        h.addStretch(1)
        new_btn = uik.icon_button("New recon", "add")
        new_btn.clicked.connect(self.new_recon)
        h.addWidget(new_btn)
        h.addSpacing(6)
        self._clock = QLabel(""); self._clock.setObjectName("clock")
        h.addWidget(self._clock)
        h.addSpacing(6)
        mn = uik.WinButton("win_min", self.showMinimized, "Minimize")
        self._max_btn = uik.WinButton("win_max", self._toggle_max, "Maximize")
        cl = uik.WinButton("win_close", self.close, "Close", close=True)
        ctl = QHBoxLayout(); ctl.setContentsMargins(0, 0, 0, 0); ctl.setSpacing(0)
        for b in (mn, self._max_btn, cl):
            ctl.addWidget(b)
        h.addLayout(ctl)
        return bar

    # ---- nav rail ----
    def _build_rail(self) -> QFrame:
        rail = QFrame(); rail.setObjectName("navRail"); rail.setFixedWidth(_RAIL_WIDE)
        self._rail = rail
        v = QVBoxLayout(rail); v.setContentsMargins(8, 10, 8, 10); v.setSpacing(4)
        self._toggle_btn = QPushButton(); self._toggle_btn.setObjectName("railToggle")
        self._toggle_btn.setToolTip("Collapse sidebar")
        self._toggle_btn.setIconSize(QSize(20, 20))
        self._toggle_btn.setIcon(icons.icon("chevron_left", 20, theme.TEXT))
        self._toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._toggle_btn.clicked.connect(self._toggle_rail)
        v.addWidget(self._toggle_btn)
        v.addSpacing(6)
        for idx, (text, icon_name) in enumerate(_NAV):
            btn = QPushButton(text); btn.setObjectName("navItem")
            btn.setCheckable(True); btn.setAutoExclusive(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIconSize(QSize(20, 20)); btn.setToolTip(text)
            btn.clicked.connect(lambda _c, i=idx: self._select_nav(i))
            v.addWidget(btn)
            self._nav.append({"btn": btn, "text": text, "icon": icon_name})
        v.addStretch(1)
        self._ver_lbl = uik.caption(f"TOP RECON {APP_VERSION}", theme.TEXT_FAINT)
        v.addWidget(self._ver_lbl)
        return rail

    # ---- pages ----
    def _build_pages(self) -> QStackedWidget:
        # Instantiate every panel once; pages compose them.
        self._input_seed = InputSeedPanel()
        self._input_seed.set_seed(self._gate.target, self._gate.apex,
                                  self._gate.active_scan)
        self._entity_types = EntityTypesPanel()
        self._entity_types.filter_changed.connect(self._on_filter)
        self._depth = DiscoveryDepthPanel()
        self._live_feed = LiveFeedPanel()
        self._modules = ActiveModulesPanel(); self._modules.build(self._engine.module_list())
        self._pivot_q = PivotQueuePanel()
        self._recent = RecentDiscoveriesPanel()
        self._summary = IntelligenceSummaryPanel(self._graph)
        self._risk = RiskPanel(self._graph)
        self._risk.finding_clicked.connect(self._focus_entity)
        self._detail = EntityDetailPanel(self._graph)
        self._detail.relation_clicked.connect(self._focus_entity)
        self._dorks = DorksPanel()
        from gui.panels.exploit_panel import ExploitQueuePanel
        self._exploit = ExploitQueuePanel(self._queue)
        self._exploit.authorize_requested.connect(self._open_exploit_auth)
        self._exploit.approve_requested.connect(self._on_exploit_approve)
        self._exploit.refuse_requested.connect(self._on_exploit_refuse)
        from gui.panels.ai_panel import AiAnalystPanel
        self._aip = AiAnalystPanel(self._ai.status(), self._ai.model)
        self._aip.triage_requested.connect(lambda: self._run_ai("triage"))
        self._aip.suggest_requested.connect(lambda: self._run_ai("suggest"))
        self._aip.report_requested.connect(lambda: self._run_ai("report"))
        self._aip.save_requested.connect(self._save_ai_report)
        self._graph_view = EntityGraphView(self._graph)
        self._graph_view.node_clicked.connect(self._on_node_clicked)
        self._google = GoogleComparePanel(self._graph)

        self._stack = QStackedWidget()
        for page in (self._page_home(), self._page_recon(), self._page_risk(),
                     self._page_simple(self._dorks), self._page_simple(self._exploit),
                     self._page_simple(self._aip), self._page_reports(),
                     self._page_settings()):
            self._stack.addWidget(page)
        return self._stack

    def _scroll_page(self, title: str, inner: QWidget) -> QWidget:
        page = QWidget()
        rootv = QVBoxLayout(page); rootv.setContentsMargins(0, 0, 0, 0); rootv.setSpacing(0)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        host = QWidget()
        c = QVBoxLayout(host); c.setContentsMargins(22, 18, 22, 22); c.setSpacing(20)
        c.addWidget(uik.title(title))
        c.addWidget(inner, 1)
        scroll.setWidget(host); uik.see_through(scroll)
        rootv.addWidget(scroll)
        return page

    def _page_simple(self, panel: QWidget) -> QWidget:
        """A full-bleed page for a panel that manages its own header."""
        page = QWidget()
        v = QVBoxLayout(page); v.setContentsMargins(22, 18, 22, 18); v.setSpacing(0)
        v.addWidget(panel, 1)
        return page

    # -- Home -----------------------------------------------------------------
    def _page_home(self) -> QWidget:
        host = QWidget()
        v = QVBoxLayout(host); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(20)
        scope = uik.Section("Authorized scope")
        self._home_scope = uik.KeyValues()
        scope.add(self._home_scope)
        note = uik.caption(
            "Organization infrastructure only. No person targeting. Every scan is "
            "logged to the audit trail.", theme.TEXT_FAINT)
        note.setWordWrap(True)
        scope.add(note)
        v.addWidget(scope)

        overview = uik.Section("This scan")
        strip = QHBoxLayout(); strip.setSpacing(28)
        self._home_kpis = {}
        for key, cap, col in (("entities", "Entities", theme.ACCENT),
                              ("subs", "Subdomains", theme.TEXT_BRIGHT),
                              ("ips", "IP addresses", theme.TEXT_BRIGHT),
                              ("risks", "High and above", theme.SEV["high"])):
            m = uik.Metric(cap, col); self._home_kpis[key] = m; strip.addWidget(m)
        strip.addStretch(1)
        overview.add(strip)
        self._home_empty = uik.caption(
            "No entities discovered yet. The scan begins automatically once a "
            "target is authorized.", theme.TEXT_FAINT)
        overview.add(self._home_empty)
        go = QPushButton("Open the recon workspace"); go.setObjectName("primary")
        go.setFixedWidth(240); go.clicked.connect(lambda: self._select_nav(_PAGE["recon"]))
        overview.add(go)
        v.addWidget(overview)
        v.addWidget(self._summary)
        v.addStretch(1)
        return self._scroll_page("Overview", host)

    # -- Recon workspace ------------------------------------------------------
    def _page_recon(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page); outer.setContentsMargins(0, 0, 0, 0); outer.setSpacing(0)
        body = QHBoxLayout(); body.setContentsMargins(22, 18, 22, 12); body.setSpacing(20)
        body.addWidget(self._recon_left())
        body.addWidget(self._recon_center(), 1)
        body_w = QWidget(); body_w.setLayout(body)
        outer.addWidget(body_w, 1)
        outer.addWidget(self._recon_bottom())
        return page

    def _recon_left(self) -> QFrame:
        panel = QFrame(); panel.setObjectName("sidePanel"); panel.setFixedWidth(300)
        self._recon_left_panel = panel
        outer = QVBoxLayout(panel); outer.setContentsMargins(18, 18, 18, 18); outer.setSpacing(16)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        content = QWidget()
        v = QVBoxLayout(content); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(20)
        v.addWidget(self._input_seed)
        v.addWidget(self._entity_types, 1)
        v.addWidget(self._depth)
        v.addStretch(1)
        scroll.setWidget(content); uik.see_through(scroll)
        outer.addWidget(scroll, 1)
        ctl = QHBoxLayout(); ctl.setSpacing(8)
        self._btn_pause = uik.icon_button("Pause", "pause")
        self._btn_pause.setToolTip("Pause or resume outgoing requests")
        self._btn_pause.clicked.connect(self._toggle_pause)
        self._btn_stop = uik.icon_button("Stop", "stop")
        self._btn_stop.setToolTip("Stop the scan; no further requests are sent")
        self._btn_stop.clicked.connect(self._on_stop)
        # Only live while a scan is running; enabled by _on_state(RUNNING).
        self._btn_pause.setEnabled(False); self._btn_stop.setEnabled(False)
        ctl.addWidget(self._btn_pause); ctl.addWidget(self._btn_stop)
        outer.addLayout(ctl)
        return panel

    def _recon_center(self) -> QWidget:
        wrap = QWidget()
        v = QVBoxLayout(wrap); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(16)
        strip = QHBoxLayout(); strip.setSpacing(28)
        self._kpi = {}
        for key, cap, col in (("entities", "Entities", theme.ACCENT),
                              ("requests", "Requests", theme.TEXT_BRIGHT),
                              ("depth", "Depth", theme.TEXT_BRIGHT),
                              ("findings", "Findings", theme.SEV["high"])):
            m = uik.Metric(cap, col); self._kpi[key] = m; strip.addWidget(m)
        strip.addStretch(1)
        v.addLayout(strip)

        # Heading, legend, and the graph controls share one row so the graph
        # keeps the vertical space the old toolbar row used.
        r1 = QHBoxLayout(); r1.setSpacing(8)
        _gh = uik.heading("Entity graph")
        _gh.setMinimumWidth(_gh.sizeHint().width())
        r1.addWidget(_gh)
        r1.addSpacing(12)
        for et in (EntityType.DOMAIN, EntityType.SUBDOMAIN, EntityType.IP_ADDRESS,
                   EntityType.CERTIFICATE, EntityType.PORT, EntityType.VULNERABILITY):
            r1.addWidget(uik.Dot(ENTITY_META[et].color, 8), 0, Qt.AlignmentFlag.AlignVCenter)
            r1.addWidget(uik.caption(ENTITY_META[et].label.split()[0], theme.TEXT_MUTED))
            r1.addSpacing(6)
        r1.addStretch(1)
        b_layout = self._tool("Layout", lambda: self._graph_view.auto_layout(),
                              tip="Re-run the force layout")
        b_fit = self._tool("Fit", lambda: self._graph_view.fit(), tip="Fit to view")
        for b in (b_layout, b_fit, self._build_view_menu()):
            r1.addWidget(b)
        v.addLayout(r1)
        self._graph_view.setFrameShape(QFrame.Shape.NoFrame)
        self._set_graph_mode("pan")

        v.addWidget(self._build_focus_bar())
        self._gstack = QStackedWidget()
        self._gstack.addWidget(self._graph_view)
        self._gstack.addWidget(self._google)
        v.addWidget(self._gstack, 1)
        return wrap

    def _build_view_menu(self) -> QPushButton:
        """A single 'View' dropdown holding the graph toggles as checkboxes,
        so the control row stays compact."""
        btn = QPushButton("View"); btn.setObjectName("tool")
        btn.setIcon(icons.icon("filter", 16, theme.COLORS["text_dim"]))
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setToolTip("Graph view options")
        m = QMenu(btn)
        self._act_select = m.addAction("Select mode (drag to box-select)")
        self._act_select.setCheckable(True)
        self._act_select.toggled.connect(
            lambda on: self._set_graph_mode("select" if on else "pan"))
        self._act_relations = m.addAction("Show relationship labels")
        self._act_relations.setCheckable(True)
        self._act_relations.toggled.connect(self._graph_view.set_show_relations)
        m.addSeparator()
        self._act_compare = m.addAction("Compare: plain Google vs fused surface")
        self._act_compare.setCheckable(True)
        self._act_compare.toggled.connect(self._toggle_google)
        self._act_expand = m.addAction("Expand graph to fill the window")
        self._act_expand.setCheckable(True)
        self._act_expand.toggled.connect(self._toggle_graph_max)
        btn.setMenu(m)
        return btn

    def _build_focus_bar(self) -> QFrame:
        bar = QFrame(); bar.setStyleSheet("background:transparent;")
        h = QHBoxLayout(bar); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(10)
        h.addWidget(uik.label("Focus node", theme.TEXT_MUTED))
        self._focus_chip = uik.value("-", theme.ACCENT_TEAL)
        h.addWidget(self._focus_chip)
        h.addStretch(1)
        self._btn_isolate = self._tool("Isolate", None, checkable=True,
                                       tip="Show only this node and its links")
        self._btn_isolate.toggled.connect(self._on_isolate)
        self._btn_centralize = self._tool("Centralise", None, checkable=True,
                                          tip="Re-root the layout on this node")
        self._btn_centralize.toggled.connect(self._on_centralize)
        exitb = self._tool("Exit focus", self._reset_focus, tip="Restore the full graph")
        for b in (self._btn_isolate, self._btn_centralize, exitb):
            h.addWidget(b)
        bar.setVisible(False)
        self._focus_bar = bar
        return bar

    def _recon_bottom(self) -> QFrame:
        """A tabbed dock: live feed, the clicked entity's detail, modules, pivot
        queue and recent discoveries. Keeping these below frees the whole right
        side for the graph; a node click jumps to the Entity detail tab."""
        bar = QFrame(); bar.setObjectName("bottomBar")
        self._recon_bottom_bar = bar
        bar.setFixedHeight(258)
        v = QVBoxLayout(bar); v.setContentsMargins(22, 8, 22, 12); v.setSpacing(8)

        tabs = [("Live feed", self._live_feed), ("Entity detail", self._detail),
                ("Modules", self._modules), ("Pivot queue", self._pivot_q),
                ("Recent", self._recent)]
        self._bottom_detail_idx = 1
        self._bottom_stack = QStackedWidget()
        self._bottom_tabs: list[QPushButton] = []
        grp = QButtonGroup(self); grp.setExclusive(True)

        strip = QHBoxLayout(); strip.setSpacing(4)
        for i, (label, widget) in enumerate(tabs):
            tbtn = QPushButton(label); tbtn.setObjectName("modeTab")
            tbtn.setCheckable(True); tbtn.setCursor(Qt.CursorShape.PointingHandCursor)
            tbtn.clicked.connect(lambda _c, idx=i: self._select_bottom_tab(idx))
            grp.addButton(tbtn); strip.addWidget(tbtn)
            self._bottom_tabs.append(tbtn)
            self._bottom_stack.addWidget(widget)
        strip.addStretch(1)
        self._recon_status = uik.caption("Idle", theme.TEXT_FAINT)
        strip.addWidget(self._recon_status); strip.addSpacing(10)
        hist = uik.icon_button("History", "clock"); hist.clicked.connect(self._show_history)
        exp = uik.icon_button("Export", "export"); exp.clicked.connect(self._export_menu)
        strip.addWidget(hist); strip.addWidget(exp)
        v.addLayout(strip)
        v.addWidget(self._bottom_stack, 1)
        self._bottom_tabs[0].setChecked(True)
        return bar

    def _select_bottom_tab(self, idx: int) -> None:
        self._bottom_stack.setCurrentIndex(idx)
        for i, b in enumerate(self._bottom_tabs):
            b.setChecked(i == idx)

    # -- Risk -----------------------------------------------------------------
    def _page_risk(self) -> QWidget:
        host = QWidget()
        v = QVBoxLayout(host); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(20)
        v.addWidget(self._risk, 1)
        return self._scroll_page("Attack surface risk", host)

    # -- Reports --------------------------------------------------------------
    def _page_reports(self) -> QWidget:
        host = QWidget()
        v = QVBoxLayout(host); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(20)
        current = uik.Section("Current results")
        self._reports_kv = uik.KeyValues(); current.add(self._reports_kv)
        brow = QHBoxLayout(); brow.setSpacing(10)
        for text, fn, ic in (("Summary", self._show_summary, "reports"),
                             ("Export JSON", self._export_json, "export"),
                             ("Export HTML", self._export_html, "export"),
                             ("Export PDF", self._export_pdf, "export")):
            b = uik.icon_button(text, ic); b.clicked.connect(fn); brow.addWidget(b)
        brow.addStretch(1)
        current.add(brow)
        v.addWidget(current)
        hist = uik.Section("History")
        hb = QHBoxLayout(); hb.setSpacing(10)
        openh = uik.icon_button("Open scan history", "clock")
        openh.clicked.connect(self._show_history)
        ai = uik.icon_button("AI report", "gauge")
        ai.clicked.connect(lambda: self._select_nav(_PAGE["ai"]))
        hb.addWidget(openh); hb.addWidget(ai); hb.addStretch(1)
        hist.add(hb)
        hist.add(uik.caption(
            "Every completed scan is snapshotted. Use history to diff a re-scan "
            "against the last one, or replay a scan step by step.", theme.TEXT_FAINT))
        v.addWidget(hist)
        v.addStretch(1)
        return self._scroll_page("Reports", host)

    # -- Settings -------------------------------------------------------------
    def _page_settings(self) -> QWidget:
        host = QWidget()
        v = QVBoxLayout(host); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(20)

        keys = uik.Section("API keys")
        self._settings_keys = uik.StatusCounts(); keys.add(self._settings_keys)
        mk = uik.icon_button("Manage keys", "key"); mk.clicked.connect(self._open_keys)
        mk.setFixedWidth(200); keys.add(mk)
        v.addWidget(keys)

        eng = uik.Section("Engine")
        kv = uik.KeyValues()
        kv.set_rows([
            ("Max pivot depth", str(self._settings.max_depth), None),
            ("Workers", str(self._settings.workers), None),
            ("Rate limit", f"{self._settings.rate_per_min} per minute", None),
            ("AI model", self._ai.model if self._ai.available() else self._ai.status(),
             theme.ACCENT if self._ai.available() else theme.TEXT_MUTED),
        ])
        eng.add(kv)
        v.addWidget(eng)

        env = uik.Section("Modules")
        self._settings_modules = uik.StatusCounts(); env.add(self._settings_modules)
        v.addWidget(env)

        about = uik.Section("About")
        about.add(uik.caption(
            "TOP RECON maps an organization's own external attack surface and fuses "
            "every source into one entity graph. Authorized testing only.",
            theme.TEXT_FAINT))
        v.addWidget(about)
        v.addStretch(1)
        return self._scroll_page("Settings", host)

    def _refresh_settings(self) -> None:
        kset = sum(1 for k in self._settings_key_ids() if self._settings.has_key(k))
        ktot = len(self._settings_key_ids())
        self._settings_keys.set_rows([
            (theme.ACCENT if kset else theme.TEXT_MUTED, "Keys configured", f"{kset} / {ktot}"),
        ])
        mods = self._engine.module_list()
        ready = sum(1 for m in mods if m.status == "Idle")
        needs = sum(1 for m in mods if m.status == "Needs Key")
        missing = sum(1 for m in mods if m.status == "Not Installed")
        self._settings_modules.set_rows([
            (theme.ACCENT, "Ready", ready),
            (theme.QUEUED, "Needs key", needs),
            (theme.TEXT_MUTED, "Not installed", missing),
        ])

    def _settings_key_ids(self) -> list:
        from config.settings import KEY_ENV
        return list(KEY_ENV.keys())

    # ---- status band (engine telemetry) ----
    def _build_status_band(self) -> QFrame:
        bar = QFrame(); bar.setObjectName("statusBand"); bar.setFixedHeight(46)
        h = QHBoxLayout(bar); h.setContentsMargins(16, 4, 16, 4); h.setSpacing(0)
        self._band: dict[str, MetricTile] = {}
        tiles = [("status", "Engine", True), ("workers", "Workers", False),
                 ("rate", "Rate limit", False), ("thru", "Throughput", False),
                 ("mem", "Memory", False), ("cpu", "CPU", False),
                 ("uptime", "Uptime", False), ("modules", "Modules", False),
                 ("sources", "Sources", True)]
        for i, (key, lab, green) in enumerate(tiles):
            t = MetricTile(lab, "-", green=green, value_px=15)
            self._band[key] = t
            h.addWidget(t)
            if i < len(tiles) - 1:
                h.addStretch(1)
        return bar

    # ================================================================= nav
    def _tool(self, text, slot, *, checkable=False, tip="") -> QPushButton:
        b = QPushButton(text); b.setObjectName("tool"); b.setCheckable(checkable)
        if tip:
            b.setToolTip(tip)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        if slot is not None:
            b.clicked.connect(lambda: slot())
        return b

    def _select_nav(self, index: int) -> None:
        self._stack.setCurrentIndex(index)
        for i, item in enumerate(self._nav):
            active = (i == index)
            item["btn"].setChecked(active)
            item["btn"].setIcon(icons.icon(item["icon"], 20,
                                theme.ACCENT if active else theme.TEXT))
        if index == _PAGE["home"]:
            self._refresh_home()
        elif index == _PAGE["reports"]:
            self._refresh_reports()
        elif index == _PAGE["settings"]:
            self._refresh_settings()

    def navigate(self, index: int) -> None:
        self._select_nav(index)

    def _toggle_rail(self) -> None:
        self._collapsed = not self._collapsed
        target = _RAIL_NARROW if self._collapsed else _RAIL_WIDE
        for item in self._nav:
            item["btn"].setText("" if self._collapsed else item["text"])
        self._ver_lbl.setVisible(not self._collapsed)
        self._toggle_btn.setIcon(icons.icon(
            "chevron_right" if self._collapsed else "chevron_left", 20, theme.TEXT))
        self._toggle_btn.setToolTip("Expand sidebar" if self._collapsed
                                    else "Collapse sidebar")
        start = self._rail.width()
        self._rail_anim = QParallelAnimationGroup(self)
        for prop in (b"minimumWidth", b"maximumWidth"):
            a = QPropertyAnimation(self._rail, prop, self)
            a.setDuration(190); a.setStartValue(start); a.setEndValue(target)
            a.setEasingCurve(QEasingCurve.Type.InOutCubic)
            self._rail_anim.addAnimation(a)
        self._rail_anim.start()

    # ================================================================= scan
    def _wire_signals(self) -> None:
        self._bridge.entity_added.connect(self._on_entity_added)
        self._bridge.module_status.connect(self._modules.update_module)
        self._bridge.stats.connect(self._on_stats)
        self._bridge.log.connect(self._live_feed.append)
        self._bridge.state.connect(self._on_state)
        self._bridge.dork_found.connect(self._on_dork_found)

    def start_scan(self) -> None:
        loop = asyncio.get_event_loop()
        kind = getattr(self._gate, "seed_kind", "domain")
        seed_type = {"domain": EntityType.DOMAIN, "mobile": EntityType.MOBILE_APP,
                     "desktop": EntityType.DESKTOP_APP}.get(kind, EntityType.DOMAIN)
        if self._gate.dork_scan:
            self._dorks.set_status_running()
        self._engine_task = loop.create_task(
            self._engine.run(self._gate.target, seed_type,
                             active_enabled=self._gate.active_scan,
                             dork_enabled=self._gate.dork_scan,
                             scope_domains=getattr(self._gate, "scope_domains", None),
                             max_depth=self._settings.max_depth))

    def _on_dork_found(self, payload: dict) -> None:
        self._dorks.add_dork(payload)

    def _on_entity_added(self, entity) -> None:
        self._recent.add(entity)
        self._graph_view.mark_dirty()

    def _on_stats(self, s: dict) -> None:
        self._kpi["entities"].set_value(str(s.get("entities", 0)))
        self._kpi["requests"].set_value(f"{s.get('requests', 0):,}")
        self._kpi["depth"].set_value(
            f"{s.get('depth_reached', 0)} / {s.get('max_depth', 4)}")

    def _on_state(self, state: str, stats: dict) -> None:
        stopped = self._user_stopped
        label = "Stopped" if (state == EngineState.DONE and stopped) else state.title()
        col = {EngineState.RUNNING: theme.ACCENT, EngineState.PAUSED: theme.QUEUED,
               EngineState.DONE: theme.ACCENT_TEAL, EngineState.IDLE: theme.TEXT_MUTED}
        if state == EngineState.DONE and stopped:
            col_v = theme.ERRORC
        else:
            col_v = col.get(state, theme.TEXT)
        self._band["status"].set_value(label)
        self._band["status"].set_color(col_v)
        self._recon_status.setText(label)
        live = state in (EngineState.RUNNING, EngineState.PAUSED) and not stopped
        self._btn_pause.setEnabled(live); self._btn_stop.setEnabled(live)
        if state != EngineState.PAUSED:
            self._btn_pause.setText("Pause")
        if state == EngineState.DONE:
            self._sync_ui()
            self._save_snapshot()

    def _save_snapshot(self) -> None:
        try:
            from profiles import store
            from audit.attestation import record_event
            path = store.save_snapshot(self._settings.profiles_dir,
                                       self._gate.apex, self._graph, self._meta())
            record_event(self._settings.audit_dir, "scan_complete",
                         f"{len(self._graph)} entities to {path.name}", self._gate.target)
            self._recon_status.setText(f"Scan saved to history: {path.name}")
        except Exception:  # noqa: BLE001
            pass

    # ---- validation / gated exploitation ----
    def _operator(self) -> str:
        import getpass
        try:
            return getpass.getuser()
        except Exception:  # noqa: BLE001
            return "operator"

    def _open_exploit_auth(self) -> None:
        from gui.panels.exploit_panel import ExploitAuthDialog
        dlg = ExploitAuthDialog(self._gate.apex, self._operator(), self)
        if dlg.exec() != ExploitAuthDialog.DialogCode.Accepted:
            return
        auth = dlg.authorization()
        if auth is None:
            return
        self._queue.authorize(auth)
        try:
            from audit.attestation import record_event
            record_event(self._settings.audit_dir, "exploit_authorized",
                         f"operator={auth.operator}", self._gate.apex)
        except Exception:  # noqa: BLE001
            pass
        self._exploit.refresh()

    def _on_exploit_refuse(self, cid: str) -> None:
        self._queue.refuse(cid)
        self._exploit.refresh()

    def _on_exploit_approve(self, cid: str) -> None:
        ok, msg = self._queue.approve(cid, self._operator())
        if not ok:
            self._exploit.refresh()
            return
        c = self._queue.get(cid)
        try:
            from audit.attestation import record_event
            record_event(self._settings.audit_dir, "exploit_approved",
                         f"{c.title} @ {c.location}", self._gate.apex)
        except Exception:  # noqa: BLE001
            pass
        try:
            loop = asyncio.get_event_loop()
            self._poc_task = loop.create_task(self._run_safe_poc(cid))
        except Exception:  # noqa: BLE001
            pass
        self._exploit.refresh()

    async def _run_safe_poc(self, cid: str) -> None:
        c = self._queue.get(cid)
        if c is None or not c.allowed:
            return
        from core.poc import safe_probe
        evidence = await safe_probe(c.location)
        self._queue.mark_executed(cid, evidence)
        try:
            from audit.attestation import record_event
            record_event(self._settings.audit_dir, "exploit_poc_run",
                         f"{c.title} @ {c.location} :: {evidence[:120]}", self._gate.apex)
        except Exception:  # noqa: BLE001
            pass
        self._exploit.refresh()

    # ---- AI analyst ----
    def _run_ai(self, kind: str) -> None:
        self._aip.set_busy(kind)
        if kind in ("triage", "suggest") and not self._ai.available():
            self._aip.show_result(kind, "AI reasoning is not configured.",
                                  self._ai.status())
            return
        try:
            from audit.attestation import record_event
            record_event(self._settings.audit_dir, "ai_analysis",
                         f"{kind} (redacted digest to {self._ai.model})", self._gate.apex)
        except Exception:  # noqa: BLE001
            pass
        try:
            loop = asyncio.get_event_loop()
            self._ai_task = loop.create_task(self._ai_worker(kind))
        except Exception:  # noqa: BLE001
            self._aip.show_result(kind, "Could not start the AI task.", self._ai.status())

    async def _ai_worker(self, kind: str) -> None:
        loop = asyncio.get_event_loop()
        findings = self._last_findings or self._risk.refresh()
        meta = self._meta()

        def work() -> str:
            if kind == "triage":
                return self._ai.triage_markdown(self._graph, findings, meta)
            if kind == "suggest":
                return self._ai.suggest_markdown(self._graph, findings, meta)
            return self._ai.report_markdown(self._graph, findings, meta)

        try:
            md = await loop.run_in_executor(None, work)
        except Exception as exc:  # noqa: BLE001
            md = f"**AI request failed**, {type(exc).__name__}: {exc}"
        self._aip.show_result(kind, md, self._ai.status())

    def _save_ai_report(self) -> None:
        md = self._aip.current_markdown()
        if not md:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save AI report", str(self._settings.reports_dir /
            f"{self._gate.apex}_ai_report.md"), "Markdown (*.md)")
        if path:
            from pathlib import Path
            exporter.export_markdown(md, Path(path))
            self._recon_status.setText(f"Saved {path}")

    def _open_keys(self) -> None:
        from gui.panels.keys_dialog import ApiKeysDialog
        dlg = ApiKeysDialog(self._settings, self)
        if dlg.exec() != ApiKeysDialog.DialogCode.Accepted:
            return
        self._engine.refresh_module_availability()
        self._modules.reset(self._engine.module_list())
        self._aip.set_status(self._ai.status(), self._ai.model)
        self._refresh_settings()

    # ---- new recon ----
    def new_recon(self) -> None:
        from gui.authorization_gate import AuthorizationGate
        gate = AuthorizationGate(self._settings, self)
        if gate.exec() != AuthorizationGate.DialogCode.Accepted:
            return
        result = gate.result()
        if result is None:
            return
        self._engine.stop()
        if self._engine_task is not None:
            self._engine_task.cancel()
            self._engine_task = None
        self._engine.reset()
        self._gate = result
        self._reset_ui_state()
        self._refresh_banner()
        self._input_seed.set_seed(result.target, result.apex, result.active_scan)
        self.start_scan()

    def _reset_ui_state(self) -> None:
        self._reset_focus()
        self._graph_view.clear_all()
        self._live_feed.clear()
        self._recent.clear()
        self._dorks.clear()
        self._queue.clear()
        self._exploit.refresh()
        self._aip.reset(self._ai.status())
        self._detail.clear()
        self._entity_types.reset_filter()
        self._entity_types.update_counts({})
        self._depth.update_depths({}, self._settings.max_depth)
        self._pivot_q.update_queue([])
        self._modules.reset(self._engine.module_list())
        self._risk.refresh()
        self._summary.update_summary(self._engine.module_list(), 0)
        self._google.update_recon(0)
        self._user_stopped = False
        self._last_graph_v = -1
        self._btn_pause.setText("Pause")
        self._btn_pause.setEnabled(False); self._btn_stop.setEnabled(False)
        self._act_compare.setChecked(False)
        self._gstack.setCurrentWidget(self._graph_view)
        self._select_bottom_tab(0)
        self._last_findings = []
        for k in self._kpi:
            self._kpi[k].set_value("0")
        self._band["status"].set_value("Idle")
        self._band["status"].set_color(theme.TEXT_MUTED)
        self._select_nav(_PAGE["recon"])

    # ---- throttled sync ----
    def _sync_ui(self) -> None:
        try:
            gv = self._graph.version
            if gv != self._last_graph_v:
                self._last_graph_v = gv
                self._graph_view.refresh()
                self._entity_types.update_counts(self._graph.counts_by_type())
                by_depth = {int(k) if not isinstance(k, int) else k: v
                            for k, v in self._graph.counts_by_depth().items()}
                self._depth.update_depths(by_depth, self._engine.max_depth)
                self._summary.update_summary(self._engine.module_list(),
                                             self._engine.rate.total_requests)
                self._last_findings = self._risk.refresh()
                self._google.update_recon(len(self._last_findings))
                self._kpi["findings"].set_value(str(len(self._last_findings)))
                for f in self._last_findings:
                    self._queue.propose(
                        finding_key=f.entity_key, target=self._gate.apex,
                        location=f.entity_value, title=f.category,
                        severity=f.severity, category=f.category, detail=f.detail)
                self._exploit.refresh()
                if self._stack.currentIndex() == _PAGE["home"]:
                    self._refresh_home()
                n = len(self._graph)
                if (not getattr(self._graph_view, "_isolated_key", None) and n <= 45
                        and n != getattr(self, "_last_fit_n", -1)):
                    self._last_fit_n = n
                    self._graph_view.fit()
            self._pivot_q.update_queue(self._engine.pending_list())
        except Exception:  # noqa: BLE001
            pass

    def _refresh_home(self) -> None:
        counts = self._graph.counts_by_type()
        n = len(self._graph)
        self._home_kpis["entities"].set_value(str(n))
        self._home_kpis["subs"].set_value(str(counts.get(EntityType.SUBDOMAIN, 0)))
        self._home_kpis["ips"].set_value(str(counts.get(EntityType.IP_ADDRESS, 0)))
        hi = sum(1 for f in self._last_findings if f.severity in ("critical", "high"))
        self._home_kpis["risks"].set_value(str(hi))
        self._home_empty.setVisible(n <= 1)
        self._home_scope.set_rows([
            ("Target", self._gate.target, theme.ACCENT),
            ("Scope apex", self._gate.apex, None),
            ("Mode", "Active and passive" if self._gate.active_scan else "Passive only",
             theme.ACCENT if self._gate.active_scan else None),
            ("Scope note", self._gate.scope_note or "-", None),
        ])

    def _refresh_reports(self) -> None:
        counts = self._graph.counts_by_type()
        self._reports_kv.set_rows([
            ("Entities", str(len(self._graph)), theme.ACCENT),
            ("Subdomains", str(counts.get(EntityType.SUBDOMAIN, 0)), None),
            ("Findings", str(len(self._last_findings)), None),
            ("High and above",
             str(sum(1 for f in self._last_findings
                     if f.severity in ("critical", "high"))), theme.SEV["high"]),
        ])

    def _update_band(self) -> None:
        mem = cpu = "-"
        if _PSUTIL:
            try:
                cpu = f"{psutil.cpu_percent():.0f}%"
                vm = psutil.virtual_memory()
                mem = f"{vm.used/1e9:.1f}/{vm.total/1e9:.1f} GB"
            except Exception:  # noqa: BLE001
                pass
        up = int(time.monotonic() - self._started_at)
        s = self._engine.stats()
        running = sum(1 for m in self._engine.module_list() if m.status == "Running")
        avail = sum(1 for m in self._engine.module_list()
                    if m.status not in ("Needs Key", "Not Installed", "Disabled"))
        b = self._band
        b["workers"].set_value(f"{s['workers']}")
        b["rate"].set_value(f"{s['rate_per_min']:,}/min")
        b["thru"].set_value(f"{s.get('throughput', 0)} req/s")
        b["mem"].set_value(mem)
        b["cpu"].set_value(cpu)
        b["uptime"].set_value(f"{up//3600}h {(up % 3600)//60}m {up % 60}s")
        b["modules"].set_value(f"{running} running")
        b["sources"].set_value(f"{avail} ready")

    def _tick_clock(self) -> None:
        self._clock.setText(datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))

    def _refresh_banner(self) -> None:
        self._scope_lbl.setText(self._gate.target)
        self._mode_lbl.setText(
            "active and passive" if self._gate.active_scan else "passive only")

    # ---- graph interactions ----
    def _toggle_graph_max(self) -> None:
        want = self._act_expand.isChecked()
        for w in (self._recon_left_panel, self._recon_bottom_bar):
            w.setVisible(not want)
        QTimer.singleShot(60, self._graph_view.fit)

    def _set_graph_mode(self, mode: str) -> None:
        if mode == "select":
            self._graph_view.setDragMode(QGraphicsView.DragMode.RubberBandDrag)
        else:
            self._graph_view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)

    def _on_filter(self, etype) -> None:
        self._graph_view.set_filter(etype)

    def _on_isolate(self, on: bool) -> None:
        if self._focus_key:
            self._graph_view.isolate(self._focus_key, on)

    def _on_centralize(self, on: bool) -> None:
        if self._focus_key:
            self._graph_view.centralize(self._focus_key, on)

    def _reset_focus(self) -> None:
        for b in (self._btn_isolate, self._btn_centralize):
            b.blockSignals(True); b.setChecked(False); b.blockSignals(False)
        self._graph_view.isolate(None, False)
        self._graph_view.centralize(None, False)
        self._focus_bar.setVisible(False)
        self._focus_key = None

    def _on_node_clicked(self, key: str) -> None:
        self._detail.show_entity(key)
        self._select_bottom_tab(self._bottom_detail_idx)
        ent = self._graph.get(key)
        if ent is not None and key != self._graph.seed_key:
            self._focus_key = key
            self._focus_chip.setText(ent.value)
            if self._btn_isolate.isChecked():
                self._graph_view.isolate(key, True)
            if self._btn_centralize.isChecked():
                self._graph_view.centralize(key, True)
            self._focus_bar.setVisible(True)
        else:
            self._reset_focus()

    def _focus_entity(self, key: str) -> None:
        self._select_nav(_PAGE["recon"])
        self._act_compare.setChecked(False)
        self._gstack.setCurrentWidget(self._graph_view)
        self._graph_view.select_key(key)
        self._detail.show_entity(key)
        self._select_bottom_tab(self._bottom_detail_idx)

    def _toggle_pause(self) -> None:
        if self._engine.state == EngineState.RUNNING:
            self._engine.pause()
            self._btn_pause.setText("Resume")
            self._recon_status.setText("Paused; outgoing requests halted")
        elif self._engine.state == EngineState.PAUSED:
            self._engine.resume()
            self._btn_pause.setText("Pause")
            self._recon_status.setText("Resumed")

    def _on_stop(self) -> None:
        self._engine.stop()
        self._user_stopped = True
        self._btn_stop.setEnabled(False)
        self._btn_pause.setEnabled(False)
        self._btn_pause.setText("Pause")
        self._band["status"].set_value("Stopped")
        self._band["status"].set_color(theme.ERRORC)
        self._recon_status.setText("Scan stopped; use New recon to start a new target")

    def _toggle_google(self) -> None:
        if self._act_compare.isChecked():
            self._gstack.setCurrentWidget(self._google)
            self._google.update_recon(len(self._last_findings))
            try:
                loop = asyncio.get_event_loop()
                loop.create_task(self._fetch_google())
            except Exception:  # noqa: BLE001
                pass
        else:
            self._gstack.setCurrentWidget(self._graph_view)

    async def _fetch_google(self) -> None:
        from transforms.websearch import fetch_google
        try:
            results, note = await fetch_google(self._settings, self._gate.apex)
            self._google.set_google_results(results, note)
        except Exception:  # noqa: BLE001
            self._google.set_google_results([], "Google search unavailable.")

    # ---- summary / history / export ----
    def _show_summary(self) -> None:
        from gui.widgets.dialog import FramelessDialog
        dlg = FramelessDialog(self, title="TOP RECON, scan summary", width=900, height=700)
        dlg.resize(900, 700)
        view = QTextBrowser(); view.setOpenExternalLinks(True)
        view.setHtml(exporter._report_html(self._graph, self._meta()))
        dlg.body.addWidget(view, 1)
        row = QHBoxLayout(); row.addStretch()
        for text, fn in (("Export JSON", self._export_json),
                         ("Export HTML", self._export_html),
                         ("Export PDF", self._export_pdf)):
            b = QPushButton(text); b.clicked.connect(fn); row.addWidget(b)
        close = QPushButton("Close"); close.setObjectName("primary")
        close.clicked.connect(dlg.accept); row.addWidget(close)
        dlg.body.addLayout(row)
        dlg.exec()

    def _show_history(self) -> None:
        from gui.panels.history_replay import HistoryDialog
        HistoryDialog(self._settings, self._gate.apex, self._graph, self).exec()

    def _export_menu(self) -> None:
        m = QMenu(self)
        m.addAction("Summary", self._show_summary)
        m.addAction("Export JSON", self._export_json)
        m.addAction("Export HTML report", self._export_html)
        m.addAction("Export PDF report", self._export_pdf)
        m.addAction("AI report", lambda: self._select_nav(_PAGE["ai"]))
        m.exec(self.cursor().pos())

    def _meta(self) -> dict:
        return {"target": self._gate.target, "apex": self._gate.apex,
                "scope_note": self._gate.scope_note,
                "active_scan": self._gate.active_scan}

    def _export_json(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export JSON", str(self._settings.reports_dir /
            f"{self._gate.apex}_recon.json"), "JSON (*.json)")
        if path:
            from pathlib import Path
            exporter.export_json(self._graph, Path(path), self._meta())
            self._recon_status.setText(f"Saved {path}")

    def _export_html(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export HTML", str(self._settings.reports_dir /
            f"{self._gate.apex}_recon.html"), "HTML (*.html)")
        if path:
            from pathlib import Path
            exporter.export_html(self._graph, Path(path), self._meta())
            self._recon_status.setText(f"Saved {path}")

    def _export_pdf(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export PDF", str(self._settings.reports_dir /
            f"{self._gate.apex}_recon.pdf"), "PDF (*.pdf)")
        if path:
            from pathlib import Path
            out, is_pdf = exporter.export_pdf(self._graph, Path(path), self._meta())
            self._recon_status.setText(
                f"Saved {out}" if is_pdf else f"No PDF engine; saved HTML: {out}")

    # ---- window chrome ----
    def _toggle_max(self) -> None:
        if self.isMaximized():
            self.showNormal()
        else:
            self.showMaximized()

    def changeEvent(self, e) -> None:
        if e.type() == QEvent.Type.WindowStateChange:
            maxed = self.isMaximized()
            self._max_btn.set_icon_name("win_restore" if maxed else "win_max")
            self._max_btn.setToolTip("Restore" if maxed else "Maximize")
        super().changeEvent(e)

    def nativeEvent(self, event_type, message):
        if IS_WINDOWS and bytes(event_type) == b"windows_generic_MSG":
            frame = getattr(self, "_frame", None)
            if frame is not None:
                handled, result = frame.handle(message)
                if handled:
                    return True, result
        return False, 0

    def closeEvent(self, event) -> None:
        try:
            self._engine.stop()
            if self._engine_task is not None:
                self._engine_task.cancel()
        except Exception:  # noqa: BLE001
            pass
        for name in ("_sync_timer", "_band_timer", "_clock_timer"):
            t = getattr(self, name, None)
            if t is not None:
                try:
                    t.stop()
                except Exception:  # noqa: BLE001
                    pass
        super().closeEvent(event)
