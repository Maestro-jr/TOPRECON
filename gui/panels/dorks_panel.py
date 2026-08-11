"""
Google Dorks tab — streams severity-classified dork results as they arrive.

Top level = severity buckets (Critical → Info); each dork sits under its bucket
showing its category, hit count and query; each hit is a child you can open in a
browser. A header summarises counts per severity and offers an export/download.
"""

from __future__ import annotations

import csv
import json

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices, QBrush
from PyQt6.QtWidgets import (QHBoxLayout, QLabel, QPushButton, QTreeWidget,
                             QTreeWidgetItem, QFileDialog)

from gui import theme
from gui.widgets.common import Panel

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
              "low": "LOW", "info": "INFO"}


class DorksPanel(Panel):
    def __init__(self, parent=None):
        super().__init__("Google Dorks", parent=parent)

        head = QHBoxLayout(); head.setSpacing(10)
        self._chips: dict[str, QLabel] = {}
        for sev in _SEV_ORDER:
            c = QLabel(f"{_SEV_LABEL[sev]} 0")
            c.setStyleSheet(f"color:{theme.SEV[sev]}; font-family:{theme.FONT_MONO};"
                            " font-size:10px; font-weight:700;")
            self._chips[sev] = c
            head.addWidget(c)
        head.addStretch()
        self._status = QLabel("Enable “Run Google Dorks” at launch to populate this tab.")
        self._status.setStyleSheet(f"color:{theme.TEXT_MUTED}; font-family:{theme.FONT_MONO};"
                                   " font-size:10px;")
        head.addWidget(self._status)
        exp = QPushButton("⬇  EXPORT"); exp.setObjectName("graphTool")
        exp.clicked.connect(self._export)
        head.addWidget(exp)
        self.body.addLayout(head)

        self._tree = QTreeWidget()
        self._tree.setColumnCount(2)
        self._tree.setHeaderLabels(["DORK / RESULT", "DETAIL"])
        self._tree.setColumnWidth(0, 320)
        self._tree.setRootIsDecorated(True)
        self._tree.itemDoubleClicked.connect(self._open_item)
        self.body.addWidget(self._tree, 1)

        self._groups: dict[str, QTreeWidgetItem] = {}
        self._counts: dict[str, int] = {s: 0 for s in _SEV_ORDER}
        self._dorks: list[dict] = []

    # -- streaming ----------------------------------------------------------
    def clear(self) -> None:
        self._tree.clear()
        self._groups.clear()
        self._counts = {s: 0 for s in _SEV_ORDER}
        self._dorks = []
        for sev in _SEV_ORDER:
            self._chips[sev].setText(f"{_SEV_LABEL[sev]} 0")
        self._status.setText("Enable “Run Google Dorks” at launch to populate this tab.")

    def set_status_running(self) -> None:
        self._status.setText("Running dorks in the background…")

    def add_dork(self, payload: dict) -> None:
        sev = payload.get("severity", "info")
        if sev not in self._counts:
            sev = "info"
        self._dorks.append(payload)
        self._counts[sev] += 1
        self._chips[sev].setText(f"{_SEV_LABEL[sev]} {self._counts[sev]}")
        mode = payload.get("mode", "")
        self._status.setText("Live search" if mode == "searched" else
                             "Quota reached — remaining shown as queries" if mode == "quota" else
                             "Catalogue mode — click a dork to run it in a browser")

        group = self._group(sev)
        col = QColor(theme.SEV[sev])
        node = QTreeWidgetItem(group)
        cat = payload.get("category", "dork")
        hits = payload.get("hits", 0)
        node.setText(0, f"● {cat}")
        node.setForeground(0, QBrush(col))
        node.setText(1, (f"{hits} hit(s)  ·  " if hits else "") + payload.get("query", ""))
        node.setForeground(1, QBrush(QColor(theme.TEXT_MUTED)))
        node.setToolTip(1, f"{payload.get('description','')}\n\n{payload.get('query','')}")
        node.setData(0, Qt.ItemDataRole.UserRole, payload.get("search_url", ""))

        results = payload.get("results") or []
        for r in results:
            child = QTreeWidgetItem(node)
            child.setText(0, "   " + (r.get("title") or r.get("link", ""))[:80])
            child.setText(1, r.get("link", ""))
            child.setForeground(0, QBrush(QColor(theme.TEXT)))
            child.setForeground(1, QBrush(QColor(theme.ACCENT_TEAL)))
            child.setToolTip(0, r.get("snippet", ""))
            child.setData(0, Qt.ItemDataRole.UserRole, r.get("link", ""))
        if not results:
            run = QTreeWidgetItem(node)
            run.setText(0, "   ▶ run this search")
            run.setForeground(0, QBrush(QColor(theme.ACCENT_TEAL)))
            run.setData(0, Qt.ItemDataRole.UserRole, payload.get("search_url", ""))
        # keep the most severe buckets open
        group.setExpanded(sev in ("critical", "high"))

    def _group(self, sev: str) -> QTreeWidgetItem:
        g = self._groups.get(sev)
        if g is None:
            g = QTreeWidgetItem(self._tree)
            g.setText(0, _SEV_LABEL[sev])
            f = g.font(0); f.setBold(True); g.setFont(0, f)
            g.setForeground(0, QBrush(QColor(theme.SEV[sev])))
            # order groups by severity
            self._groups[sev] = g
            self._reorder_groups()
        g.setText(0, f"{_SEV_LABEL[sev]}  ({self._counts[sev]})")
        return g

    def _reorder_groups(self) -> None:
        # Detach all and re-add in severity order (small N — cheap).
        present = [s for s in _SEV_ORDER if s in self._groups]
        for s in present:
            idx = self._tree.indexOfTopLevelItem(self._groups[s])
            if idx >= 0:
                self._tree.takeTopLevelItem(idx)
        for s in present:
            self._tree.addTopLevelItem(self._groups[s])

    # -- interaction / export ----------------------------------------------
    def _open_item(self, item: QTreeWidgetItem, _col: int) -> None:
        url = item.data(0, Qt.ItemDataRole.UserRole)
        if url:
            QDesktopServices.openUrl(QUrl(url))

    def _export(self) -> None:
        if not self._dorks:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export dork results", "top-recon-dorks.json",
            "JSON (*.json);;CSV (*.csv);;HTML (*.html)")
        if not path:
            return
        try:
            if path.endswith(".csv"):
                self._export_csv(path)
            elif path.endswith(".html"):
                self._export_html(path)
            else:
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(self._dorks, fh, indent=2)
        except OSError:
            pass

    def _export_csv(self, path: str) -> None:
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["severity", "category", "hits", "query", "result_link"])
            for d in self._dorks:
                links = [r.get("link", "") for r in (d.get("results") or [])] or [""]
                for link in links:
                    w.writerow([d.get("severity"), d.get("category"), d.get("hits"),
                                d.get("query"), link])

    def _export_html(self, path: str) -> None:
        rows = []
        for d in sorted(self._dorks, key=lambda x: _SEV_ORDER.index(
                x.get("severity", "info")) if x.get("severity") in _SEV_ORDER else 9):
            col = theme.SEV.get(d.get("severity", "info"), "#888")
            res = "".join(f"<li><a href='{r.get('link','')}'>{r.get('title','') or r.get('link','')}</a></li>"
                          for r in (d.get("results") or []))
            rows.append(
                f"<tr><td style='color:{col};font-weight:700'>{d.get('severity','').upper()}</td>"
                f"<td>{d.get('category','')}</td><td>{d.get('hits',0)}</td>"
                f"<td><code>{d.get('query','')}</code></td><td><ul>{res}</ul></td></tr>")
        html = (
            "<html><head><meta charset='utf-8'><style>"
            "body{background:#0b0f16;color:#cfe;font-family:monospace;padding:20px}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #223;"
            "padding:6px;text-align:left;vertical-align:top}a{color:#2fe0b0}"
            "</style></head><body><h2>TOP RECON — Google Dork Results</h2>"
            "<table><tr><th>Severity</th><th>Category</th><th>Hits</th>"
            "<th>Dork</th><th>Results</th></tr>" + "".join(rows) + "</table></body></html>")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
