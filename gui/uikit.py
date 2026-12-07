"""Shared UI primitives for TOP RECON, from the desktop UI kit.

A section is a sentence-case label, a 1px rule, and its content. There are no
cards, no rounded or bordered boxes, and no box inside a box. Status shows as a
small painted dot, never a banner. Compose every screen from these.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from PyQt6.QtCore import Qt, QSize, QRectF
from PyQt6.QtGui import QColor, QPainter, QBrush, QPen, QFont
from PyQt6.QtWidgets import (
    QLabel, QWidget, QFrame, QVBoxLayout, QHBoxLayout, QGridLayout, QSizePolicy,
    QLayout, QPushButton,
)

from gui import theme
from gui import uikit_icons as icons

COLORS = theme.COLORS


# ---- text helpers ----------------------------------------------------------
def _lbl(text: str, size: int, weight: int, color: str, mono: bool = False) -> QLabel:
    lbl = QLabel(text)
    family = theme.FONT_MONO if mono else theme.FONT_UI
    lbl.setStyleSheet(
        f"color:{color}; font-size:{size}px; font-weight:{weight};"
        f"font-family:{family}; background:transparent;")
    return lbl


def title(text: str, color: Optional[str] = None) -> QLabel:
    return _lbl(text, 18, 700, color or COLORS["text"])


def heading(text: str, color: Optional[str] = None) -> QLabel:
    return _lbl(text, 13, 600, color or COLORS["text"])


def caption(text: str, color: Optional[str] = None) -> QLabel:
    return _lbl(text, 11, 400, color or COLORS["text_dim"])


def label(text: str, color: Optional[str] = None) -> QLabel:
    return _lbl(text, 12, 400, color or COLORS["text_dim"])


def value(text: str, color: Optional[str] = None) -> QLabel:
    return _lbl(text, 12, 600, color or COLORS["text"])


def mono(text: str, color: Optional[str] = None) -> QLabel:
    return _lbl(text, 12, 500, color or COLORS["text"], mono=True)


# ---- see-through scroll ----------------------------------------------------
def see_through(scroll) -> None:
    """Let a scroll area show the band or ground behind it. Call after setWidget."""
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setAutoFillBackground(False)
    scroll.viewport().setAutoFillBackground(False)
    hosted = scroll.widget()
    if hosted is not None:
        hosted.setAutoFillBackground(False)


# ---- buttons ---------------------------------------------------------------
def icon_button(text: str, icon_name: str, parent=None,
                color: str = COLORS["text_dim"]) -> QPushButton:
    """A secondary button with a leading geometric icon, so it reads as
    something to press rather than as a label. Pass ``color`` to tint the icon
    (for example ``on_accent`` when the button is a #primary accent fill)."""
    btn = QPushButton(text, parent)
    btn._icon_name = icon_name
    btn.setIcon(icons.icon(icon_name, 16, color))
    btn.setIconSize(QSize(16, 16))
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    return btn


# ---- rule ------------------------------------------------------------------
class Rule(QFrame):
    """The 1px hairline. The only divider, horizontal or vertical."""

    def __init__(self, horizontal: bool = True, strong: bool = False, parent=None):
        super().__init__(parent)
        tone = COLORS["edge"] if strong else COLORS["rule"]
        self.setStyleSheet(f"background:{tone};")
        if horizontal:
            self.setFixedHeight(1)
            self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        else:
            self.setFixedWidth(1)
            self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)


# ---- section ---------------------------------------------------------------
class Section(QFrame):
    """A sentence-case label, a 1px rule, and a body. The grouping primitive.
    There is no Card: hierarchy comes from the label weight and the rule."""

    def __init__(self, title_text: str, parent=None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(8)
        head = QLabel(title_text)
        head.setProperty("role", "sectionLabel")
        outer.addWidget(head)
        outer.addWidget(Rule())
        self._body = QVBoxLayout()
        self._body.setContentsMargins(0, 0, 0, 0)
        self._body.setSpacing(8)
        outer.addLayout(self._body)
        self._head = head

    def set_title(self, title_text: str) -> None:
        self._head.setText(title_text)

    def body(self) -> QVBoxLayout:
        return self._body

    def add(self, item) -> None:
        if isinstance(item, QLayout):
            self._body.addLayout(item)
        else:
            self._body.addWidget(item)


# ---- dot + status ----------------------------------------------------------
class Dot(QWidget):
    """A small filled circle. The only status glyph: geometry, not a picture."""

    def __init__(self, color: str, size: int = 9, parent=None):
        super().__init__(parent)
        self._color = color
        self._size = size
        self.setFixedSize(size, size)

    def set_color(self, color: str) -> None:
        self._color = color
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(self._size, self._size)

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(QColor(self._color)))
        p.drawEllipse(0, 0, self._size, self._size)
        p.end()


class StatusLabel(QWidget):
    """A coloured dot and a sentence-case label. No pill, no border, no fill."""

    def __init__(self, color: str, text: str, size: int = 12, weight: int = 600,
                 parent=None):
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(7)
        row.addWidget(Dot(color, 9), 0, Qt.AlignmentFlag.AlignVCenter)
        row.addWidget(_lbl(text, size, weight, color))
        row.addStretch(1)


# ---- key / value grid ------------------------------------------------------
class KeyValues(QWidget):
    """An aligned key/value grid. Keys dim on the left, values weighted on the right."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._grid = QGridLayout(self)
        self._grid.setContentsMargins(0, 0, 0, 0)
        self._grid.setHorizontalSpacing(12)
        self._grid.setVerticalSpacing(9)
        self._grid.setColumnStretch(0, 1)

    def set_rows(self, rows: List[Tuple[str, str, Optional[str]]]) -> None:
        while self._grid.count():
            item = self._grid.takeAt(0)
            w = item.widget()
            if w:
                w.setParent(None)
                w.deleteLater()
        for i, (k, v, color) in enumerate(rows):
            klbl = label(k)
            vlbl = value(v, color)
            vlbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._grid.addWidget(klbl, i, 0)
            self._grid.addWidget(vlbl, i, 1)


# ---- metric ----------------------------------------------------------------
class Metric(QWidget):
    """A number with a caption under it, for the KPI strip. A zero stays muted."""

    def __init__(self, caption_text: str, color: Optional[str] = None, parent=None):
        super().__init__(parent)
        v = QVBoxLayout(self)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(1)
        self._active = color or COLORS["text"]
        self._value = _lbl("0", 24, 700, COLORS["text_faint"])
        v.addWidget(self._value)
        v.addWidget(caption(caption_text))

    def _paint(self, text: str) -> None:
        live = text.strip() not in ("0", "", "-")
        col = self._active if live else COLORS["text_faint"]
        self._value.setStyleSheet(
            f"color:{col}; font-size:24px; font-weight:700;"
            f"font-family:{theme.FONT_UI}; background:transparent;")

    def set_value(self, text: str) -> None:
        self._value.setText(text)
        self._paint(text)


# ---- meter -----------------------------------------------------------------
class Meter(QWidget):
    """A thin horizontal fill bar. No border, no radius."""

    def __init__(self, height: int = 6, parent=None):
        super().__init__(parent)
        self._v = 0.0
        self._color = COLORS["accent"]
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_value(self, frac: float, color: Optional[str] = None) -> None:
        self._v = max(0.0, min(1.0, frac))
        if color:
            self._color = color
        self.update()

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        w, h = self.width(), self.height()
        p.fillRect(0, 0, w, h, QColor(COLORS["rule"]))
        p.fillRect(0, 0, int(w * self._v), h, QColor(self._color))
        p.end()


# ---- status counts ---------------------------------------------------------
class StatusCounts(QWidget):
    """A ramp as count rows: a coloured dot, a label, a count."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._v = QVBoxLayout(self)
        self._v.setContentsMargins(0, 0, 0, 0)
        self._v.setSpacing(8)

    def set_rows(self, rows) -> None:
        while self._v.count():
            item = self._v.takeAt(0)
            w = item.widget()
            if w:
                w.setParent(None)
                w.deleteLater()
        for color, text, count in rows:
            row = QHBoxLayout()
            row.setContentsMargins(0, 0, 0, 0)
            row.setSpacing(8)
            row.addWidget(Dot(color, 9), 0, Qt.AlignmentFlag.AlignVCenter)
            row.addWidget(label(text))
            row.addStretch(1)
            row.addWidget(value(str(count)))
            holder = QWidget()
            holder.setLayout(row)
            self._v.addWidget(holder)


# ---- ring gauge ------------------------------------------------------------
class RingGauge(QWidget):
    """A thin stroked ring with the figure in the middle. A dash when no value."""

    def __init__(self, size: int = 118, parent=None):
        super().__init__(parent)
        self._size = size
        self._value: Optional[int] = None
        self._color = COLORS["accent"]
        self._suffix = "of 100"
        self.setFixedSize(size, size)

    def set_value(self, v: Optional[int], color: Optional[str] = None,
                  suffix: str = "of 100") -> None:
        self._value = v
        self._color = color or COLORS["accent"]
        self._suffix = suffix
        self.update()

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        s = self._size
        m = 10
        rect = QRectF(m, m, s - 2 * m, s - 2 * m)
        track = QPen(QColor(COLORS["rule"]))
        track.setWidthF(7)
        track.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(track)
        p.drawArc(rect, 0, 360 * 16)
        if self._value is not None:
            arc = QPen(QColor(self._color))
            arc.setWidthF(7)
            arc.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(arc)
            span = int(360 * 16 * max(0, min(100, self._value)) / 100)
            p.drawArc(rect, 90 * 16, -span)
        num = str(self._value) if self._value is not None else "-"
        p.setPen(QColor(COLORS["text"] if self._value is not None
                        else COLORS["text_faint"]))
        f = QFont("Segoe UI")
        f.setPixelSize(int(s * 0.28))
        f.setBold(True)
        p.setFont(f)
        top = QRectF(m, m + 4, s - 2 * m, (s - 2 * m) * 0.62)
        p.drawText(top, Qt.AlignmentFlag.AlignCenter, num)
        cap = QFont("Segoe UI")
        cap.setPixelSize(int(s * 0.10))
        p.setFont(cap)
        p.setPen(QColor(COLORS["text_faint"]))
        bot = QRectF(m, m + (s - 2 * m) * 0.54, s - 2 * m, (s - 2 * m) * 0.4)
        p.drawText(bot, Qt.AlignmentFlag.AlignCenter, self._suffix)
        p.end()


# ---- brand mark ------------------------------------------------------------
class ReconMark(QWidget):
    """A small radar / target mark, the TOP RECON wordmark glyph. Geometry only."""

    def __init__(self, size: int = 26, parent=None):
        super().__init__(parent)
        self._size = size
        self.setFixedSize(size, size)

    def sizeHint(self) -> QSize:
        return QSize(self._size, self._size)

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        s = self._size
        accent = QColor(COLORS["accent"])
        pen = QPen(accent)
        pen.setWidthF(max(1.4, s * 0.075))
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        m = s * 0.12
        p.drawEllipse(QRectF(m, m, s - 2 * m, s - 2 * m))
        p.drawEllipse(QRectF(s * 0.34, s * 0.34, s * 0.32, s * 0.32))
        cx = cy = s / 2
        p.drawLine(int(cx), int(cy), int(s - m), int(m))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(accent))
        r = s * 0.07
        p.drawEllipse(QRectF(cx - r, cy - r, 2 * r, 2 * r))
        p.end()


# ---- window control button -------------------------------------------------
class WinButton(QPushButton):
    """A title-bar window control: a geometric icon that brightens on hover, and
    for close turns dark against the red hover fill."""

    def __init__(self, icon_name: str, slot, tip: str, close: bool = False,
                 parent=None):
        super().__init__(parent)
        self.setObjectName("winClose" if close else "winBtn")
        self._name = icon_name
        self._normal = COLORS["text_dim"]
        self._hover = COLORS["video"] if close else COLORS["text"]
        self.setToolTip(tip)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        # Fill the full title-bar height so the hover fill reaches the corner.
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)
        self.clicked.connect(slot)
        self.setIconSize(QSize(16, 16))
        self._paint(self._normal)

    def set_icon_name(self, name: str) -> None:
        self._name = name
        self._paint(self._hover if self.underMouse() else self._normal)

    def set_hot(self, hot: bool) -> None:
        if bool(self.property("hot")) == hot:
            return
        self.setProperty("hot", hot)
        self.style().unpolish(self)
        self.style().polish(self)
        self._paint(self._hover if hot else self._normal)

    def _paint(self, color: str) -> None:
        self.setIcon(icons.icon(self._name, 16, color))

    def enterEvent(self, e) -> None:
        self._paint(self._hover)
        super().enterEvent(e)

    def leaveEvent(self, e) -> None:
        self._paint(self._normal)
        super().leaveEvent(e)


# ---- clear a dynamic layout ------------------------------------------------
def clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        w = item.widget()
        if w:
            w.setParent(None)
            w.deleteLater()
        elif item.layout():
            clear_layout(item.layout())
