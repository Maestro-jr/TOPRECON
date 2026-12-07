"""API keys manager.

Enter and persist the optional keys that unlock key-gated sources. Saves to
``config/.env`` and applies to the running session, then the caller refreshes
module availability so newly-keyed modules light up live. House style: flat rows
with a status dot, no cards and no badge pills.
"""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (QHBoxLayout, QLabel, QLineEdit, QPushButton,
                             QScrollArea, QVBoxLayout, QWidget, QFrame)

from gui import theme
from gui import uikit as uik
from gui import brand_icons
from gui.widgets.dialog import FramelessDialog

# source id -> (display name, what a key unlocks). Each row is marked with the
# service's own brand glyph (see gui/brand_icons.py).
KEY_SOURCES = [
    ("shodan",        "Shodan",            "Open ports, services, banners, CVEs"),
    ("virustotal",    "VirusTotal",        "IP and domain reputation and associations"),
    ("hibp",          "Have I Been Pwned", "Breaches affecting the org domain"),
    ("hunter",        "Hunter.io",         "Org email addresses and patterns"),
    ("github",        "GitHub token",      "Code search for exposed secrets and configs"),
    ("urlscan",       "URLScan.io",        "Lookalike and suspicious URL scans"),
    ("censys_id",     "Censys API ID",     "Hosts, services, certificates"),
    ("censys_secret", "Censys API secret", "Paired with the Censys API ID"),
    ("zoomeye",       "ZoomEye",           "Alternative host and service source"),
    ("builtwith",     "BuiltWith",         "Domain technology stack"),
    ("dehashed",      "DeHashed",          "Exposed credential data"),
    ("leakix",        "LeakIX",            "Exposed services and leaks"),
    ("checkphish",    "CheckPhish",        "Phishing verdict on lookalike domains"),
    ("abuseipdb",     "AbuseIPDB",         "IP abuse reports"),
    ("otx",           "AlienVault OTX",    "Threat-intel pulses on IPs and domains"),
    ("google_cse",    "Google CSE key",    "Google dorks and the comparison view"),
    ("google_cx",     "Google CSE CX",     "Google custom-search engine id"),
    ("anthropic",     "Anthropic (Claude)", "AI triage, next-step advice and reports"),
]


class _KeyRow(QFrame):
    def __init__(self, kid, name, unlocks, env_name, initial):
        super().__init__()
        self.kid = kid
        h = QHBoxLayout(self); h.setContentsMargins(0, 4, 0, 4); h.setSpacing(12)
        ico = QLabel(); ico.setFixedWidth(26)
        ico.setPixmap(brand_icons.logo_pixmap(kid, 20))
        ico.setAlignment(Qt.AlignmentFlag.AlignCenter)
        h.addWidget(ico, 0, Qt.AlignmentFlag.AlignVCenter)
        col = QVBoxLayout(); col.setSpacing(1)
        col.addWidget(uik.value(name))
        col.addWidget(uik.caption(unlocks, theme.TEXT_FAINT))
        h.addLayout(col, 1)
        env = uik.caption(env_name, theme.TEXT_FAINT); env.setFixedWidth(150)
        h.addWidget(env)
        self.field = QLineEdit(initial)
        self.field.setEchoMode(QLineEdit.EchoMode.Password)
        self.field.setPlaceholderText("paste key")
        self.field.setFixedWidth(170)
        h.addWidget(self.field)


class ApiKeysDialog(FramelessDialog):
    def __init__(self, settings, parent=None):
        super().__init__(parent, title="TOP RECON, API keys", width=760, height=680)
        self._settings = settings
        self._rows: list[_KeyRow] = []
        self._build()

    def _build(self) -> None:
        self.body.addWidget(uik.title("API keys"))
        intro = uik.caption(
            "Every key is optional. A source with no key shows 'Needs key' and is "
            "skipped; the rest of the engine runs regardless. Keys are saved to "
            "config/.env (git-ignored) and applied to this session immediately.",
            theme.TEXT_FAINT)
        intro.setWordWrap(True)
        self.body.addWidget(intro)

        from config.settings import KEY_ENV
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        host = QWidget()
        col = QVBoxLayout(host); col.setSpacing(4); col.setContentsMargins(0, 4, 8, 4)
        for i, (kid, name, unlocks) in enumerate(KEY_SOURCES):
            env_name = KEY_ENV.get(kid, kid.upper())
            row = _KeyRow(kid, name, unlocks, env_name, self._settings.get_key(kid))
            self._rows.append(row)
            col.addWidget(row)
            if i < len(KEY_SOURCES) - 1:
                rule = QFrame(); rule.setFixedHeight(1)
                rule.setStyleSheet(f"background:{theme.BORDER};")
                col.addWidget(rule)
        col.addStretch()
        scroll.setWidget(host); uik.see_through(scroll)
        self.body.addWidget(scroll, 1)

        show = QPushButton("Show keys"); show.setCheckable(True)
        show.toggled.connect(self._toggle_echo)
        row = QHBoxLayout(); row.addWidget(show); row.addStretch()
        cancel = QPushButton("Cancel"); cancel.clicked.connect(self.reject)
        save = QPushButton("Save keys"); save.setObjectName("primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel); row.addWidget(save)
        self.body.addLayout(row)

    def _toggle_echo(self, show: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if show else QLineEdit.EchoMode.Password
        for r in self._rows:
            r.field.setEchoMode(mode)

    def _save(self) -> None:
        values = {r.kid: r.field.text().strip() for r in self._rows}
        try:
            self._settings.persist_keys(values)
        except Exception:  # noqa: BLE001, a write failure must not crash the app
            pass
        self.accept()
