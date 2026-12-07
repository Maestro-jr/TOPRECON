"""Per-source brand marks for the API-keys dialog.

Each key-gated source is labelled with the service's own mark so a row is
recognisable at a glance: the real brand glyph where one is published (the CC0
Simple Icons set), and a brand-coloured lettermark for the services that do not
publish one. Marks are rendered to crisp pixmaps on demand; nothing here hits
the network at runtime.
"""

from __future__ import annotations

from PyQt6.QtCore import Qt, QByteArray, QRectF
from PyQt6.QtGui import QPixmap, QPainter, QColor, QFont
from PyQt6.QtSvg import QSvgRenderer

# Official simplified brand glyphs (Simple Icons, CC0), viewBox 0 0 24 24, one
# path each. Colour is the brand colour, lightened where the mark would be too
# dark to read on the app's near-black ground.
_LOGOS: dict[str, tuple[str, str]] = {
    "virustotal": ("#4A5BFF",
        "M10.87 12L0 22.68h24V1.32H0zm10.73 8.52H5.28l8.637-8.448L5.28 3.48H21.6z"),
    "hibp": ("#4E93AE",
        "M1.89 3.872 0 13.598h4.7l1.889-9.726ZM7.171 8.56l-.98 5.038h4.7l.98-5.038Zm5.936 "
        "1.306-.723 3.732h4.7l.722-3.732Zm6.192 0-.723 3.732h4.7L24 9.866ZM5.912 15.09l-.979 "
        "5.038h4.7l.98-5.038z"),
    "github": ("#E6EDF3",
        "M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 "
        "0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 "
        "3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 "
        "2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 "
        "0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 "
        "1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 "
        "2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 "
        "2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 "
        "12.297c0-6.627-5.373-12-12-12"),
    "google": ("#4285F4",
        "M12.48 10.92v3.28h7.84c-.24 1.84-.853 3.187-1.787 4.133-1.147 1.147-2.933 2.4-6.053 "
        "2.4-4.827 0-8.6-3.893-8.6-8.72s3.773-8.72 8.6-8.72c2.6 0 4.507 1.027 5.907 2.347l2.307-2.307C18.747 "
        "1.44 16.133 0 12.48 0 5.867 0 .307 5.387.307 12s5.56 12 12.173 12c3.573 0 6.267-1.173 "
        "8.373-3.36 2.16-2.16 2.84-5.213 2.84-7.667 0-.76-.053-1.467-.173-2.053H12.48z"),
    "anthropic": ("#D97757",
        "M17.3041 3.541h-3.6718l6.696 16.918H24Zm-10.6082 0L0 20.459h3.7442l1.3693-3.5527h7.0052l1.3693 "
        "3.5528h3.7442L10.5363 3.5409Zm-.3712 10.2232 2.2914-5.9456 2.2914 5.9456Z"),
}

# key id -> which logo to draw (several keys map to one service's mark).
_KID_LOGO = {
    "virustotal": "virustotal", "hibp": "hibp", "github": "github",
    "anthropic": "anthropic", "google_cse": "google", "google_cx": "google",
}

# Services with no published simple-icon: a brand-coloured lettermark instead.
_LETTER: dict[str, tuple[str, str]] = {
    "shodan":    ("S", "#E74C3C"),
    "hunter":    ("h", "#FF6B4A"),
    "urlscan":   ("U", "#4DD0E1"),
    "censys_id": ("C", "#2FB5E8"),
    "censys_secret": ("C", "#2FB5E8"),
    "zoomeye":   ("Z", "#2FE0B0"),
    "builtwith": ("B", "#7C9AFF"),
    "dehashed":  ("D", "#FF4D5E"),
    "leakix":    ("L", "#FF6EC7"),
    "checkphish": ("P", "#E3C341"),
    "abuseipdb": ("A", "#FF8A3C"),
    "otx":       ("O", "#3FD07F"),
}


def _svg_pixmap(color: str, path: str, size: int, scale: int) -> QPixmap:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
           f'<path fill="{color}" d="{path}"/></svg>')
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    px = QPixmap(size * scale, size * scale)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(p, QRectF(0, 0, size * scale, size * scale))
    p.end()
    px.setDevicePixelRatio(scale)
    return px


def _letter_pixmap(letter: str, color: str, size: int, scale: int) -> QPixmap:
    px = QPixmap(size * scale, size * scale)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
    f = QFont("Segoe UI", int(size * scale * 0.66))
    f.setWeight(QFont.Weight.Black)
    p.setFont(f)
    p.setPen(QColor(color))
    p.drawText(QRectF(0, 0, size * scale, size * scale),
               int(Qt.AlignmentFlag.AlignCenter), letter)
    p.end()
    px.setDevicePixelRatio(scale)
    return px


def logo_pixmap(kid: str, size: int = 20, scale: int = 2) -> QPixmap:
    """A pixmap of the source's mark at ``size`` logical px, rendered crisp."""
    slug = _KID_LOGO.get(kid)
    if slug is not None:
        color, path = _LOGOS[slug]
        return _svg_pixmap(color, path, size, scale)
    letter, color = _LETTER.get(kid, ("?", "#8aa0b4"))
    return _letter_pixmap(letter, color, size, scale)
