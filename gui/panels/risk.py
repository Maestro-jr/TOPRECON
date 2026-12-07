"""Attack-surface risk panel: findings by severity with MITRE recon mapping.

House style: the severity ramp shows as a row of dot + label + count (the
semantic colours, unaltered), then a flush list of findings coloured by
severity. No bordered chips, no boxes.
"""

from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import QListWidget, QListWidgetItem

from gui import theme
from gui.widgets.common import Panel
from gui.uikit import StatusCounts
from core.risk import analyze, summarize


class RiskPanel(Panel):
    finding_clicked = pyqtSignal(str)   # entity key

    def __init__(self, graph_model, parent=None):
        super().__init__("Attack surface risk", parent=parent)
        self._model = graph_model
        self._counts = StatusCounts()
        self.body.addWidget(self._counts)
        self._list = QListWidget()
        self._list.itemClicked.connect(self._on_click)
        self.body.addWidget(self._list, 1)

    def refresh(self) -> list:
        findings = analyze(self._model)
        counts = summarize(findings)
        self._counts.set_rows([
            (theme.SEV[s], s.capitalize(), counts.get(s, 0))
            for s in ("critical", "high", "medium", "low", "info")
        ])
        self.set_badge(str(len(findings)))
        self._list.clear()
        for f in findings[:120]:
            head = QListWidgetItem(f"{f.category}  ({f.severity})")
            head.setForeground(QColor(theme.SEV.get(f.severity, theme.TEXT)))
            head.setData(Qt.ItemDataRole.UserRole, f.entity_key)
            self._list.addItem(head)
            sub = QListWidgetItem(f"    {f.entity_value}, {f.detail}")
            sub.setForeground(QColor(theme.TEXT_MUTED))
            sub.setData(Qt.ItemDataRole.UserRole, f.entity_key)
            self._list.addItem(sub)
            if f.mitre_id:
                mit = QListWidgetItem(f"    MITRE {f.mitre_id}  {f.mitre_name}")
                mit.setForeground(QColor(theme.ACCENT_TEAL))
                self._list.addItem(mit)
        if not findings:
            self._list.addItem(QListWidgetItem("No attack-surface risks flagged yet."))
        return findings

    def _on_click(self, item: QListWidgetItem) -> None:
        key = item.data(Qt.ItemDataRole.UserRole)
        if key:
            self.finding_clicked.emit(key)
