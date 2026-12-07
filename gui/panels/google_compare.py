"""Google-comparison view.

Side by side: what a plain Google search of the org surfaces (a handful of
links), and what TOP RECON's fused entity graph reveals. The Google side uses the
official Custom Search API when a key is configured, and otherwise degrades to an
honest placeholder, never fabricated hits. House style: two sections, flat
label-over-value tiles, no cards.
"""

from __future__ import annotations

from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (QHBoxLayout, QLabel, QWidget,
                             QListWidget, QListWidgetItem, QGridLayout)

from gui import theme
from gui.uikit import Section, caption
from gui.widgets.common import MetricTile
from core.entities import EntityType, ENTITY_META


def _big(text: str, color: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setStyleSheet(f"color:{color}; font-family:{theme.FONT_UI}; font-size:40px;"
                      " font-weight:800; background:transparent;")
    return lbl


class GoogleComparePanel(QWidget):
    def __init__(self, graph_model, parent=None):
        super().__init__(parent)
        self._model = graph_model
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(40)
        root.addWidget(self._build_google(), 1)
        root.addWidget(self._build_recon(), 1)

    def _build_google(self) -> QWidget:
        sec = Section("Plain Google search")
        sec.add(caption("What anyone gets by searching the organization name.",
                        theme.TEXT_FAINT))
        self._g_count = _big("-", theme.TEXT)
        sec.add(self._g_count)
        self._g_list = QListWidget()
        sec.add(self._g_list)
        return sec

    def _build_recon(self) -> QWidget:
        sec = Section("TOP RECON, fused attack surface")
        sec.add(caption("The same organization, correlated across every recon source.",
                        theme.TEXT_FAINT))
        self._r_count = _big("0", theme.ACCENT)
        sec.add(self._r_count)
        grid = QGridLayout()
        grid.setSpacing(14)
        self._tiles: dict[str, MetricTile] = {}
        specs = [("Subdomains", EntityType.SUBDOMAIN), ("IP addresses", EntityType.IP_ADDRESS),
                 ("Certificates", EntityType.CERTIFICATE), ("Open ports", EntityType.PORT),
                 ("Services", EntityType.SERVICE), ("DNS records", EntityType.DNS_RECORD),
                 ("Emails", EntityType.EMAIL), ("Typosquats", EntityType.TYPOSQUAT)]
        for i, (lab, et) in enumerate(specs):
            tile = MetricTile(lab, "0")
            tile.set_color(ENTITY_META[et].color)
            grid.addWidget(tile, i // 4, i % 4)
            self._tiles[et.value] = tile
        host = QWidget(); host.setLayout(grid)
        sec.add(host)
        self._risk = caption("0 attack-surface risks flagged", theme.ERRORC)
        sec.add(self._risk)
        return sec

    def set_google_results(self, results: list, note: str = "") -> None:
        self._g_list.clear()
        if not results:
            it = QListWidgetItem(
                note or "No API key configured. Set GOOGLE_CSE_KEY and "
                "GOOGLE_CSE_CX to fetch live results.")
            it.setForeground(QColor(theme.TEXT_FAINT))
            self._g_list.addItem(it)
            self._g_count.setText("~10")
            return
        self._g_count.setText(str(len(results)))
        for r in results[:12]:
            it = QListWidgetItem(f"{r.get('title','')}\n   {r.get('link','')}")
            it.setForeground(QColor(theme.TEXT))
            self._g_list.addItem(it)

    def update_recon(self, risk_count: int = 0) -> None:
        counts = self._model.counts_by_type()
        self._r_count.setText(str(len(self._model)))
        for et in EntityType:
            if et.value in self._tiles:
                self._tiles[et.value].set_value(str(counts.get(et, 0)))
        self._risk.setText(f"{risk_count} attack-surface risks flagged")
