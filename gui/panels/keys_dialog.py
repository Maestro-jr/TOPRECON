"""
API Keys manager — enter and persist the optional keys that unlock key-gated
sources. Saves to ``config/.env`` and applies to the running session, then the
caller refreshes module availability so newly-keyed modules light up live.

Each source is a card: an icon chip, name + what it unlocks, a SET / NOT SET
badge, its env-var name, and a (hidden) input revealed with "Show keys".
"""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (QHBoxLayout, QLabel, QLineEdit, QPushButton,
                             QScrollArea, QVBoxLayout, QWidget, QFrame)

from gui import theme
from gui.widgets.dialog import FramelessDialog

# source id → (display name, what a key unlocks, chip glyph, chip colour).
KEY_SOURCES = [
    ("shodan",        "Shodan",            "Open ports, services, banners, CVEs",     "◉", "#e74c3c"),
    ("virustotal",    "VirusTotal",        "IP / domain reputation & associations",   "∑", "#3aa0ff"),
    ("hibp",          "Have I Been Pwned", "Breaches affecting the org domain",        "H", "#b06aff"),
    ("hunter",        "Hunter.io",         "Org email addresses & patterns",           "⟐", "#ff8c42"),
    ("github",        "GitHub Token",      "Code search for exposed secrets / configs","⌥", "#d6dde6"),
    ("urlscan",       "URLScan.io",        "Lookalike / suspicious URL scans",         "⊙", "#4dd0e1"),
    ("censys_id",     "Censys API ID",     "Hosts, services, certificates",            "⬡", "#f0a020"),
    ("censys_secret", "Censys API Secret", "Paired with the Censys API ID",            "⬡", "#f0a020"),
    ("zoomeye",       "ZoomEye",           "Alternative host / service source",        "◎", "#2fe0b0"),
    ("builtwith",     "BuiltWith",         "Domain technology stack",                  "▤", "#7c9aff"),
    ("dehashed",      "DeHashed",          "Exposed credential data",                  "◈", "#ff4d5e"),
    ("leakix",        "LeakIX",            "Exposed services & leaks",                 "◇", "#ff6ec7"),
    ("checkphish",    "CheckPhish",        "Phishing verdict on lookalike domains",    "⚠", "#e3c341"),
    ("abuseipdb",     "AbuseIPDB",         "IP abuse reports",                         "⛨", "#ff8a3c"),
    ("otx",           "AlienVault OTX",    "Threat-intel pulses on IPs / domains",     "◐", "#3fd07f"),
    ("google_cse",    "Google CSE Key",    "Google Compare view search",               "G", "#3aa0ff"),
    ("google_cx",     "Google CSE CX",     "Google Compare search-engine id",          "G", "#3aa0ff"),
]


class _KeyCard(QFrame):
    def __init__(self, kid, name, unlocks, glyph, colour, env_name, initial):
        super().__init__()
        self.setObjectName("keyCard")
        self.kid = kid
        h = QHBoxLayout(self); h.setContentsMargins(12, 10, 12, 10); h.setSpacing(12)

        chip = QLabel(glyph); chip.setFixedSize(34, 34)
        chip.setAlignment(Qt.AlignmentFlag.AlignCenter)
        chip.setStyleSheet(
            f"background:{colour}22; color:{colour}; border:1px solid {colour}66;"
            "border-radius:8px; font-size:16px; font-weight:700;")
        h.addWidget(chip)

        col = QVBoxLayout(); col.setSpacing(1)
        name_l = QLabel(name); name_l.setObjectName("keyName")
        desc_l = QLabel(unlocks); desc_l.setObjectName("keyDesc")
        col.addWidget(name_l); col.addWidget(desc_l)
        h.addLayout(col, 1)

        self.badge = QLabel("SET" if initial else "NOT SET")
        self.badge.setObjectName("keyBadgeSet" if initial else "keyBadgeUnset")
        self.badge.setFixedWidth(58); self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        h.addWidget(self.badge)
        env_l = QLabel(env_name); env_l.setObjectName("keyEnv")
        env_l.setFixedWidth(112)
        h.addWidget(env_l)

        self.field = QLineEdit(initial)
        self.field.setEchoMode(QLineEdit.EchoMode.Password)
        self.field.setPlaceholderText("paste key…")
        self.field.setFixedWidth(140)
        self.field.textChanged.connect(self._refresh_badge)
        h.addWidget(self.field)

    def _refresh_badge(self, txt: str) -> None:
        has = bool(txt.strip())
        self.badge.setText("SET" if has else "NOT SET")
        self.badge.setObjectName("keyBadgeSet" if has else "keyBadgeUnset")
        self.badge.style().unpolish(self.badge); self.badge.style().polish(self.badge)


class ApiKeysDialog(FramelessDialog):
    def __init__(self, settings, parent=None):
        super().__init__(parent, title="TOP RECON — API Keys Manager", width=720, height=680)
        self._settings = settings
        self._cards: list[_KeyCard] = []
        self._build()

    def _build(self) -> None:
        intro = QLabel(
            "Every key is optional. A source with no key shows “Needs Key” and is "
            "skipped — the rest of the engine runs regardless. Keys are saved to "
            "config/.env (git-ignored) and applied to this session immediately.")
        intro.setWordWrap(True)
        intro.setStyleSheet(f"color:{theme.TEXT_MUTED}; font-family:{theme.FONT_UI};"
                            " font-size:11px;")
        self.body.addWidget(intro)

        from config.settings import KEY_ENV
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        host = QWidget(); host.setStyleSheet("background:transparent;")
        col = QVBoxLayout(host); col.setSpacing(8); col.setContentsMargins(2, 4, 8, 4)
        for kid, name, unlocks, glyph, colour in KEY_SOURCES:
            env_name = KEY_ENV.get(kid, kid.upper())
            card = _KeyCard(kid, name, unlocks, glyph, colour, env_name,
                            self._settings.get_key(kid))
            self._cards.append(card)
            col.addWidget(card)
        col.addStretch()
        scroll.setWidget(host)
        self.body.addWidget(scroll, 1)

        show = QPushButton("👁  Show keys"); show.setCheckable(True)
        show.toggled.connect(self._toggle_echo)
        row = QHBoxLayout(); row.addWidget(show); row.addStretch()
        cancel = QPushButton("Cancel"); cancel.clicked.connect(self.reject)
        save = QPushButton("💾  Save keys"); save.setObjectName("primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel); row.addWidget(save)
        self.body.addLayout(row)

    def _toggle_echo(self, show: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if show else QLineEdit.EchoMode.Password
        for c in self._cards:
            c.field.setEchoMode(mode)

    def _save(self) -> None:
        values = {c.kid: c.field.text().strip() for c in self._cards}
        try:
            self._settings.persist_keys(values)
        except Exception:  # noqa: BLE001 — a write failure must not crash the app
            pass
        self.accept()
