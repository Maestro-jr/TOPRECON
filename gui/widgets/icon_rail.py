"""
Left navigation rail — collapsible/expandable. Collapsed it is a slim glyph
strip; expanded it shows full labels so nothing is cramped. A chevron at the top
toggles the two states and the hosting dock resizes to match.
"""

from __future__ import annotations

from typing import Callable

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (QFrame, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
                             QButtonGroup, QSizePolicy)

from gui import theme

_COLLAPSED = 54
_EXPANDED = 194


class _RailButton(QPushButton):
    def __init__(self, glyph: str, label: str, checkable: bool):
        super().__init__()
        self.setObjectName("railBtn")
        self.setCheckable(checkable)
        self.setFixedHeight(44)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setToolTip(label)
        self._glyph = glyph
        self._label = label
        h = QHBoxLayout(self); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(12)
        self._ic = QLabel(glyph)
        self._ic.setFixedWidth(_COLLAPSED - 8)
        self._ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._tx = QLabel(label)
        h.addWidget(self._ic); h.addWidget(self._tx); h.addStretch()
        self.toggled.connect(self._recolor)
        self._recolor(False)

    def _recolor(self, on: bool) -> None:
        c = theme.ACCENT if on else theme.TEXT_MUTED
        self._ic.setStyleSheet(f"color:{c}; font-size:17px; background:transparent;")
        self._tx.setStyleSheet(f"color:{c}; font-family:{theme.FONT_MONO}; font-size:10px;"
                               " font-weight:700; letter-spacing:1px; background:transparent;")

    def set_expanded(self, on: bool) -> None:
        self._tx.setVisible(on)


class IconRail(QFrame):
    width_changed = pyqtSignal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("iconRail")
        self._expanded = False
        self._buttons: list[_RailButton] = []
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)
        self.setFixedWidth(_COLLAPSED)

        self._v = QVBoxLayout(self)
        self._v.setContentsMargins(0, 8, 0, 10)
        self._v.setSpacing(3)
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)

        self._toggle = QPushButton("☰"); self._toggle.setObjectName("railToggle")
        self._toggle.setFixedHeight(38)
        self._toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self._toggle.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._toggle.clicked.connect(self.toggle)
        self._v.addWidget(self._toggle)
        self._v.addSpacing(4)

    def add_button(self, glyph: str, label: str, on_click: Callable[[], None],
                   *, checkable: bool = True) -> _RailButton:
        b = _RailButton(glyph, label, checkable)
        b.set_expanded(self._expanded)
        b.clicked.connect(lambda: on_click())
        if checkable:
            self._group.addButton(b)
        self._buttons.append(b)
        self._v.addWidget(b)
        return b

    def add_spacer(self) -> None:
        self._v.addStretch(1)

    def toggle(self) -> None:
        self._expanded = not self._expanded
        w = _EXPANDED if self._expanded else _COLLAPSED
        self.setFixedWidth(w)
        self._toggle.setText("‹  COLLAPSE" if self._expanded else "☰")
        for b in self._buttons:
            b.set_expanded(self._expanded)
        self.width_changed.emit(w)
