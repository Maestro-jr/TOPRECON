"""
TOP RECON theme, rebuilt on the desktop UI kit.

House style: one ground colour, side bands separated by a tone step rather than a
border, hierarchy from size and weight, the accent (neon green) spent on one
thing per screen. There are no cards, no nested boxes and no callout tiles.

The identity colour stays TOP RECON's own green. The kit's token names
(COLORS[...]) map onto this app's existing palette so the painted widgets (the
entity graph, the gauges) and the stylesheet read the same values and cannot
drift. The original constant names are kept below so nothing that imported them
breaks.
"""

from __future__ import annotations

# --- legacy palette constants (kept: the painted widgets import these) -------
BG_DEEP      = "#060a11"     # the single window ground
BG_PANEL     = "#0b111b"     # side bands, title bar, bottom bar (a tone step)
BG_PANEL_HI  = "#0e1622"     # inputs, button fill, flat-item hover
BORDER       = "#16212f"     # divider hairline, meter track
BORDER_HI    = "#1d2c3e"     # stronger edge: input/button border, header underline

ACCENT       = "#00e676"     # the one accent, neon green
ACCENT_TEAL  = "#26c6da"     # secondary teal, used sparingly for relations
ACCENT_DIM   = "#0f8a52"     # hover border on secondary buttons, selection edge

TEXT_BRIGHT  = "#d6e4ee"     # primary text, values
TEXT         = "#9fb3c2"     # labels, body, inactive nav
TEXT_MUTED   = "#5f7688"     # captions, empty states
TEXT_FAINT   = "#3d4f5e"     # muted zero metrics, disabled

RUNNING      = "#00e676"
QUEUED       = "#e0a441"
NEEDS_KEY    = "#c77dff"
MISSING      = "#5f7688"
ERRORC       = "#ff5b6e"

# The semantic status ramp. Fixed. Never recoloured to the brand.
SEV = {
    "critical": "#ff4d5e",
    "high":     "#ff8a3c",
    "medium":   "#e3c341",
    "low":      "#3fd07f",
    "info":     "#3aa0ff",
}

FONT_MONO = "'JetBrains Mono','Cascadia Mono','Consolas','Courier New',monospace"
FONT_UI   = "'Segoe UI','Inter',sans-serif"
ON_ACCENT = "#06140c"        # text drawn on an accent fill
SEL       = "#0d2a1c"        # green-tinted selection / checked fill
ACCENT_HI = "#3df08c"        # primary button hover (only referenced here)


# --- kit token vocabulary (names from the desktop UI kit) --------------------
COLORS = {
    "ground":     BG_DEEP,
    "band":       BG_PANEL,
    "raised":     BG_PANEL_HI,
    "raised_hi":  "#142436",
    "rule":       BORDER,
    "edge":       BORDER_HI,
    "text":       TEXT_BRIGHT,
    "text_dim":   TEXT,
    "text_faint": TEXT_MUTED,
    "accent":     ACCENT,
    "accent_dim": ACCENT_DIM,
    "on_accent":  ON_ACCENT,
    "sel":        SEL,
    "ok":         "#3fd07f",
    "warn":       QUEUED,
    "partial":    "#ff8a3c",
    "frag":       NEEDS_KEY,
    "danger":     ERRORC,
    "video":      "#05080c",
}

# Status strings (module states and severities) to a ramp colour, for the
# painted status dots and labels.
STATUS_COLORS = {
    "Running": RUNNING, "Idle": TEXT_MUTED, "Queued": QUEUED,
    "Needs Key": NEEDS_KEY, "Not Installed": MISSING, "Disabled": TEXT_FAINT,
    "Error": ERRORC, "Ready": ACCENT,
    "critical": SEV["critical"], "high": SEV["high"], "medium": SEV["medium"],
    "low": SEV["low"], "info": SEV["info"],
    "ok": COLORS["ok"], "warn": COLORS["warn"], "danger": COLORS["danger"],
}


def status_color(value: str) -> str:
    return STATUS_COLORS.get(value, TEXT)


def primary_css() -> str:
    """Inline accent-button style, for a primary button inside a see-through
    container whose transparent background would otherwise strip the rule off it."""
    return (f"QPushButton{{background:{ACCENT}; border:none; color:{ON_ACCENT};"
            f" font-weight:700; font-size:13px; padding:11px 16px; min-height:18px;}}"
            f"QPushButton:hover{{background:{ACCENT_HI};}}"
            f"QPushButton:disabled{{background:{BORDER}; color:{TEXT_FAINT};}}")


def stylesheet() -> str:
    c = COLORS
    return f"""
* {{
    font-family: {FONT_UI};
    color: {c['text_dim']};
    outline: none;
    font-size: 12px;
}}
QWidget#root {{ background: {c['ground']}; }}

/* bands: a tone step, never a border */
QFrame#titleBar, QFrame#navRail, QFrame#sidePanel, QFrame#rightPanel,
QFrame#bottomBar, QFrame#statusBand {{ background: {c['band']}; }}

QLabel#appName {{ color: {c['text']}; font-size: 15px; font-weight: 700;
    letter-spacing: 0.3px; }}
QLabel#appTag  {{ color: {c['text_faint']}; font-size: 11px; }}
QLabel#clock   {{ color: {c['text_dim']}; font-size: 11px;
    font-family: {FONT_MONO}; }}

/* window controls: full title-bar height, flush into the corner */
QPushButton#winBtn, QPushButton#winClose {{
    background: transparent; border: none;
    min-width: 46px; max-width: 46px;
}}
QPushButton#winBtn:hover {{ background: {c['raised']}; }}
QPushButton#winBtn[hot="true"] {{ background: {c['raised']}; }}
QPushButton#winClose:hover {{ background: {c['danger']}; }}

/* nav rail */
QPushButton#navItem {{
    background: transparent; border: none; border-left: 3px solid transparent;
    text-align: left; padding: 9px 13px; color: {c['text_dim']}; font-size: 13px;
}}
QPushButton#navItem:hover {{ background: {c['raised']}; }}
QPushButton#navItem:checked {{
    color: {c['text']}; border-left: 3px solid transparent;
    background: {c['raised_hi']};
}}
QPushButton#railToggle {{ background: transparent; border: none; padding: 8px;
    color: {c['text_dim']}; }}
QPushButton#railToggle:hover {{ background: {c['raised']}; color: {c['text']}; }}

/* section label: sentence case, weight carries it, no accent */
QLabel[role="sectionLabel"], QLabel#sectionLabel {{
    color: {c['text_dim']}; font-size: 12px; font-weight: 600;
}}

/* secondary buttons: a flat fill and a hairline edge, never bare text */
QPushButton {{
    background: {c['raised']}; border: 1px solid {c['edge']}; min-height: 18px;
    padding: 7px 14px; font-size: 12px; color: {c['text']};
}}
QPushButton:hover {{ background: {c['raised_hi']}; border-color: {c['accent_dim']};
    color: {c['text']}; }}
QPushButton:pressed {{ background: {c['rule']}; }}
QPushButton:checked {{ background: {c['sel']}; color: {c['accent']};
    border-color: {c['accent_dim']}; }}
QPushButton:disabled {{ color: {c['text_faint']}; background: {c['band']};
    border-color: {c['rule']}; }}

/* the one primary action wears the accent */
QPushButton#primary {{
    background: {c['accent']}; border: none; color: {c['on_accent']};
    font-weight: 700; font-size: 13px; padding: 11px 16px;
}}
QPushButton#primary:hover {{ background: {ACCENT_HI}; }}
QPushButton#primary:disabled {{ background: {c['rule']}; color: {c['text_faint']}; }}

/* a compact secondary used on the graph toolbar and focus bar */
QPushButton#tool {{ padding: 6px 12px; font-size: 12px; }}

/* inputs: a single hairline, never a card */
QComboBox, QLineEdit, QSpinBox, QDateTimeEdit {{
    background: {c['raised']}; border: 1px solid {c['edge']};
    padding: 7px 9px; color: {c['text']};
    selection-background-color: {c['accent_dim']};
}}
QComboBox:focus, QLineEdit:focus, QSpinBox:focus, QDateTimeEdit:focus {{
    border-color: {c['accent']};
}}
QComboBox QAbstractItemView {{
    background: {c['raised']}; border: 1px solid {c['edge']};
    selection-background-color: {c['raised_hi']}; selection-color: {c['accent']};
}}

/* dropdown menus: flat panel, hairline edge, no rounded chrome */
QMenu {{ background: {c['raised']}; border: 1px solid {c['edge']};
    color: {c['text']}; padding: 4px; }}
QMenu::item {{ padding: 6px 26px 6px 24px; background: transparent; }}
QMenu::item:selected {{ background: {c['raised_hi']}; color: {c['text']}; }}
QMenu::item:checked {{ color: {c['accent']}; }}
QMenu::separator {{ height: 1px; background: {c['rule']}; margin: 4px 6px; }}
QMenu::indicator {{ width: 14px; height: 14px; left: 7px;
    background: {c['raised']}; border: 1px solid {c['edge']}; }}
QMenu::indicator:checked {{ background: {c['accent']}; border-color: {c['accent']}; }}

/* checkbox: a visible box, accent when checked */
QCheckBox {{ spacing: 8px; color: {c['text']}; font-size: 12px; }}
QCheckBox:disabled {{ color: {c['text_faint']}; }}
QCheckBox::indicator {{ width: 15px; height: 15px;
    background: {c['raised']}; border: 1px solid {c['edge']}; }}
QCheckBox::indicator:checked {{ background: {c['accent']}; border-color: {c['accent']}; }}

/* slider */
QSlider::groove:horizontal {{ height: 3px; background: {c['edge']}; }}
QSlider::sub-page:horizontal {{ background: {c['accent']}; }}
QSlider::handle:horizontal {{ background: {c['accent']}; width: 14px; height: 14px;
    margin: -6px 0; border-radius: 7px; }}

/* scroll areas show the ground/band behind them, never a white viewport */
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget {{ background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QAbstractScrollArea {{ background: transparent; }}

/* flush lists and tables: a hairline under the header, no gridlines, no boxes */
QListWidget, QTreeWidget {{ background: transparent; border: none; outline: 0; }}
QListWidget::item {{ padding: 6px 8px; color: {c['text_dim']}; }}
QListWidget::item:hover {{ background: {c['raised']}; }}
QListWidget::item:selected {{ background: {c['raised_hi']}; color: {c['accent']}; }}
QTreeWidget::item {{ padding: 4px 4px; color: {c['text_dim']}; }}
QTreeWidget::item:selected {{ background: {c['raised_hi']}; color: {c['text']}; }}
QTableWidget {{ background: transparent; border: none; gridline-color: transparent; }}
QTableWidget::item {{ padding: 6px 8px; border: none; color: {c['text_dim']}; }}
QTableWidget::item:selected {{ background: {c['raised_hi']}; color: {c['text']}; }}
QHeaderView {{ background: {c['ground']}; border: none; }}
QHeaderView::section {{ background: {c['ground']}; color: {c['text_faint']};
    padding: 8px; border: none; border-bottom: 1px solid {c['edge']};
    font-size: 11px; font-weight: 600; }}
QTableCornerButton::section {{ background: transparent; border: none; }}

/* secondary tab strip */
QPushButton#modeTab {{ background: transparent; border: none;
    border-bottom: 2px solid transparent; padding: 7px 12px; font-size: 12px;
    color: {c['text_dim']}; }}
QPushButton#modeTab:hover {{ color: {c['text']}; }}
QPushButton#modeTab:checked {{ color: {c['accent']};
    border-bottom: 2px solid {c['accent']}; }}

/* log console */
QPlainTextEdit#log {{ background: {c['band']}; border: none; color: {c['text_dim']};
    font-family: {FONT_MONO}; font-size: 11px; padding: 6px; }}

/* progress */
QProgressBar {{ background: {c['raised']}; border: none; height: 10px;
    text-align: center; color: {c['text_dim']}; font-size: 10px; }}
QProgressBar::chunk {{ background: {c['accent']}; }}

QLabel#statusText {{ color: {c['text_faint']}; font-size: 11px; }}

/* scrollbars */
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {c['edge']}; border-radius: 5px;
    min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background: {c['accent_dim']}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {c['edge']}; border-radius: 5px;
    min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

/* frameless dialog chrome (kept dialogs) */
QFrame#dlgFrame {{ background: {c['ground']}; border: 1px solid {c['edge']}; }}
QFrame#dlgTitle {{ background: {c['band']}; }}
QLabel#dlgTitleText {{ color: {c['text']}; font-size: 12px; font-weight: 700; }}

QToolTip {{ background: {c['raised']}; color: {c['text']};
    border: 1px solid {c['edge']}; padding: 5px; }}
"""
