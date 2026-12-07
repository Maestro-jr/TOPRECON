"""Reusable building blocks.

``Panel`` is the grouping primitive in the house style: a sentence-case label, a
1px hairline rule, and a flat body. There is no card, no border and no fill. The
public API (title, badge, scrollable, body, set_badge, add_view_all,
add_header_widget, add_footer) is unchanged so every panel keeps working.
"""

from __future__ import annotations

from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPen, QFont
from PyQt6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget,
                             QSizePolicy, QScrollArea)

from gui import theme


class _ViewAll(QLabel):
    """A small 'View all' link shown in a panel header."""
    clicked = pyqtSignal()

    def __init__(self, text: str = "View all"):
        super().__init__(text)
        self.setStyleSheet(
            f"color:{theme.ACCENT}; font-family:{theme.FONT_UI}; font-size:11px;"
            " font-weight:600; background:transparent;")
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, e):
        self.clicked.emit()


class Panel(QFrame):
    """A titled section: label + hairline + body. No card, no border.

    Pass ``scrollable=True`` to place the body inside a see-through scroll area so
    a long list scrolls instead of cramming.
    """

    def __init__(self, title: str, badge: str = "", parent: Optional[QWidget] = None,
                 *, scrollable: bool = False):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(8)

        head = QFrame()
        hl = QHBoxLayout(head)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.setSpacing(8)
        self._title = QLabel(title)
        self._title.setProperty("role", "sectionLabel")
        hl.addWidget(self._title)
        self._badge = QLabel(badge)
        self._badge.setStyleSheet(
            f"color:{theme.TEXT_MUTED}; font-family:{theme.FONT_UI};"
            " font-size:12px; font-weight:600; background:transparent;")
        hl.addWidget(self._badge)
        hl.addStretch()
        root.addWidget(head)
        self._head_layout = hl

        rule = QFrame()
        rule.setFixedHeight(1)
        rule.setStyleSheet(f"background:{theme.BORDER};")
        root.addWidget(rule)

        if scrollable:
            area = QScrollArea()
            area.setWidgetResizable(True)
            area.setFrameShape(QFrame.Shape.NoFrame)
            area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            area.setAutoFillBackground(False)
            area.viewport().setAutoFillBackground(False)
            host = QWidget()
            host.setAutoFillBackground(False)
            self.body = QVBoxLayout(host)
            self.body.setContentsMargins(0, 0, 6, 0)
            self.body.setSpacing(6)
            area.setWidget(host)
            root.addWidget(area, 1)
            self._scroll = area
        else:
            self.body = QVBoxLayout()
            self.body.setContentsMargins(0, 0, 0, 0)
            self.body.setSpacing(6)
            root.addLayout(self.body, 1)
            self._scroll = None
        self._root = root

    def set_badge(self, text: str) -> None:
        self._badge.setText(text)

    def add_header_widget(self, w: QWidget) -> None:
        self._head_layout.addWidget(w)

    def add_view_all(self, on_click=None) -> _ViewAll:
        link = _ViewAll()
        if on_click is not None:
            link.clicked.connect(on_click)
        self._head_layout.addWidget(link)
        return link

    def add_footer(self, w: QWidget) -> None:
        self._root.addWidget(w)


class MetricTile(QWidget):
    """A compact label-over-value tile (kept for compatibility)."""

    def __init__(self, label: str, value: str = "-", green: bool = False,
                 value_px: int = 18, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._value_px = value_px
        v = QVBoxLayout(self)
        v.setContentsMargins(10, 4, 10, 4)
        v.setSpacing(1)
        self._lbl = QLabel(label)
        self._lbl.setStyleSheet(
            f"color:{theme.TEXT_MUTED}; font-family:{theme.FONT_UI}; font-size:11px;"
            " background:transparent;")
        self._val = QLabel(value)
        self._color = theme.ACCENT if green else theme.TEXT_BRIGHT
        self._apply(self._color)
        v.addWidget(self._val)
        v.addWidget(self._lbl)

    def _apply(self, color: str) -> None:
        self._val.setStyleSheet(
            f"color:{color}; font-family:{theme.FONT_UI}; font-size:{self._value_px}px;"
            " font-weight:700; background:transparent;")

    def set_value(self, value: str) -> None:
        self._val.setText(value)

    def set_color(self, color: str) -> None:
        self._color = color
        self._apply(color)


class MiniBar(QFrame):
    """A slim horizontal magnitude bar. Flat, no radius."""

    def __init__(self, color: str = theme.ACCENT, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._value = 0.0
        self._color = color
        self.setFixedHeight(6)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_value(self, frac: float) -> None:
        self._value = max(0.0, min(1.0, frac))
        self.update()

    def set_color(self, color: str) -> None:
        self._color = color
        self.update()

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        w, h = self.width(), self.height()
        p.fillRect(0, 0, w, h, QColor(theme.BORDER))
        if self._value > 0:
            p.fillRect(0, 0, int(w * self._value), h, QColor(self._color))
        p.end()


class ConfidenceGauge(QWidget):
    """Circular confidence-score gauge rendered as a sweeping arc."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._score = 0
        self._label = "-"
        self.setMinimumSize(140, 140)

    def set_score(self, score: int, label: str = "") -> None:
        self._score = max(0, min(100, int(score)))
        if not label:
            label = ("High" if self._score >= 75 else
                     "Medium" if self._score >= 40 else "Low")
        self._label = label
        self.update()

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        side = min(self.width(), self.height()) - 12
        rect = _rectf((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        pen = QPen(QColor(theme.BORDER), 9)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawArc(rect, 0, 360 * 16)
        col = (theme.ACCENT if self._score >= 75 else
               theme.QUEUED if self._score >= 40 else theme.ERRORC)
        pen = QPen(QColor(col), 9)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        span = int(360 * 16 * self._score / 100)
        p.drawArc(rect, 90 * 16, -span)
        p.setPen(QColor(col))
        f = QFont("Segoe UI", 26, QFont.Weight.Bold)
        p.setFont(f)
        p.drawText(rect, Qt.AlignmentFlag.AlignCenter, str(self._score))
        p.setPen(QColor(theme.TEXT_MUTED))
        f2 = QFont("Segoe UI", 9)
        p.setFont(f2)
        lr = _rectf(rect.left(), rect.center().y() + 24, rect.width(), 20)
        p.drawText(lr, Qt.AlignmentFlag.AlignCenter, self._label)
        p.end()


def _rectf(x, y, w, h):
    from PyQt6.QtCore import QRectF
    return QRectF(x, y, w, h)
