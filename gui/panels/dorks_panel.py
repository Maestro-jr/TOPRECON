"""
Google Dorks tab, streams dork outcomes, honestly separated:

  * FINDINGS , dorks that were actually run and returned hits, bucketed by
    severity (Critical -> Info). These are the only things counted in the header.
  * CHECKED · NO RESULTS, dorks run that returned nothing (the site is clean
    for that query).
  * CANDIDATE QUERIES · NOT RUN, with no search key we cannot search, so these
    are queries to run manually (click to open in a browser). They are NOT
    findings and are never counted as such.

Each finding expands to its hits (open in browser); each candidate expands to a
"run this search" link. Export to JSON/CSV/HTML.
"""

from __future__ import annotations

import csv
import json

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices, QBrush
from PyQt6.QtWidgets import (QHBoxLayout, QLabel, QTreeWidget,
                             QTreeWidgetItem, QFileDialog)

from gui import theme
from gui import uikit as uik
from gui.widgets.common import Panel

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium",
              "low": "Low", "info": "Info"}
_NORESULT = "_clear"
_CANDIDATE = "_candidate"


class DorksPanel(Panel):
    def __init__(self, parent=None):
        super().__init__("Google dorks", parent=parent)

        head = QHBoxLayout(); head.setSpacing(10)
        lead = QLabel("Findings"); lead.setObjectName("sectionLabel")
        head.addWidget(lead)
        self._chips: dict[str, QLabel] = {}
        for sev in _SEV_ORDER:
            c = QLabel(f"{_SEV_LABEL[sev]} 0")
            c.setStyleSheet(f"color:{theme.SEV[sev]}; font-family:{theme.FONT_MONO};"
                            " font-size:10px; font-weight:700;")
            self._chips[sev] = c
            head.addWidget(c)
        head.addStretch()
        self._status = QLabel("Enable 'Run Google Dorks' at launch to populate this tab.")
        self._status.setWordWrap(True)
        self._status.setStyleSheet(f"color:{theme.TEXT_MUTED}; font-family:{theme.FONT_MONO};"
                                   " font-size:10px;")
        head.addWidget(self._status, 1)
        exp = uik.icon_button("Export", "export")
        exp.clicked.connect(self._export)
        head.addWidget(exp)
        self.body.addLayout(head)

        self._tree = QTreeWidget()
        self._tree.setColumnCount(2)
        self._tree.setHeaderLabels(["Dork or result", "Detail"])
        self._tree.setColumnWidth(0, 340)
        self._tree.itemDoubleClicked.connect(self._open_item)
        self.body.addWidget(self._tree, 1)

        self._groups: dict[str, QTreeWidgetItem] = {}
        self._counts: dict[str, int] = {s: 0 for s in _SEV_ORDER}
        self._clear_n = 0
        self._cand_n = 0
        self._dorks: list[dict] = []

    # -- streaming ----------------------------------------------------------
    def set_status_running(self) -> None:
        self._status.setText("Running dorks in the background...")

    def clear(self) -> None:
        self._tree.clear()
        self._groups.clear()
        self._counts = {s: 0 for s in _SEV_ORDER}
        self._clear_n = self._cand_n = 0
        self._dorks = []
        for sev in _SEV_ORDER:
            self._chips[sev].setText(f"{_SEV_LABEL[sev]} 0")
        self._status.setText("Enable 'Run Google Dorks' at launch to populate this tab.")

    def add_dork(self, payload: dict) -> None:
        self._dorks.append(payload)
        mode = payload.get("mode", "catalogue")
        found = payload.get("found", False)
        sev = payload.get("severity", "info")
        if sev not in self._counts:
            sev = "info"

        if found:
            bucket, colour = sev, QColor(theme.SEV[sev])
            self._counts[sev] += 1
            self._chips[sev].setText(f"{_SEV_LABEL[sev]} {self._counts[sev]}")
            detail = f"{payload.get('hits', 0)} hit(s)  ·  {payload.get('query','')}"
        elif mode == "searched":
            bucket, colour = _NORESULT, QColor(theme.TEXT_MUTED)
            self._clear_n += 1
            detail = f"no results  ·  {payload.get('query','')}"
        else:  # catalogue / quota / error, not actually run
            bucket, colour = _CANDIDATE, QColor(theme.QUEUED)
            self._cand_n += 1
            detail = f"not run  ·  {payload.get('query','')}"

        group = self._group(bucket)
        node = QTreeWidgetItem(group)
        node.setText(0, f"{payload.get('category','dork')}")
        node.setForeground(0, QBrush(colour))
        node.setText(1, detail)
        node.setForeground(1, QBrush(QColor(theme.TEXT_MUTED)))
        node.setToolTip(1, f"{payload.get('description','')}\n\n{payload.get('query','')}")
        node.setData(0, Qt.ItemDataRole.UserRole, payload.get("search_url", ""))

        for r in (payload.get("results") or []):
            child = QTreeWidgetItem(node)
            child.setText(0, "   " + (r.get("title") or r.get("link", ""))[:80])
            child.setText(1, r.get("link", ""))
            child.setForeground(0, QBrush(QColor(theme.TEXT)))
            child.setForeground(1, QBrush(QColor(theme.ACCENT_TEAL)))
            child.setToolTip(0, r.get("snippet", ""))
            child.setData(0, Qt.ItemDataRole.UserRole, r.get("link", ""))
        if not payload.get("results"):
            run = QTreeWidgetItem(node)
            run.setText(0, "   Run this search in a browser")
            run.setForeground(0, QBrush(QColor(theme.ACCENT_TEAL)))
            run.setData(0, Qt.ItemDataRole.UserRole, payload.get("search_url", ""))

        group.setExpanded(bucket in ("critical", "high"))
        self._update_status(mode)

    def _update_status(self, mode: str) -> None:
        findings = sum(self._counts.values())
        if mode == "catalogue":
            self._status.setText(
                f"No Google CSE key, dorks were not run. {self._cand_n} candidate "
                "quer(ies) listed to run manually. Add GOOGLE_CSE_KEY and "
                "GOOGLE_CSE_CX in Settings for live results.")
        elif mode == "quota":
            self._status.setText(
                f"Search quota reached, {findings} finding(s); remaining dorks listed "
                "as candidates. Try again tomorrow or raise the CSE quota.")
        else:
            self._status.setText(
                f"Live search, {findings} finding(s), {self._clear_n} checked with no "
                "results.")

    def _group(self, bucket: str) -> QTreeWidgetItem:
        g = self._groups.get(bucket)
        if g is None:
            g = QTreeWidgetItem(self._tree)
            f = g.font(0); f.setBold(True); g.setFont(0, f)
            if bucket in _SEV_ORDER:
                g.setForeground(0, QBrush(QColor(theme.SEV[bucket])))
            elif bucket == _NORESULT:
                g.setForeground(0, QBrush(QColor(theme.TEXT_MUTED)))
            else:
                g.setForeground(0, QBrush(QColor(theme.QUEUED)))
            self._groups[bucket] = g
            self._reorder_groups()
        g.setText(0, self._group_title(bucket))
        return g

    def _group_title(self, bucket: str) -> str:
        if bucket in _SEV_ORDER:
            return f"{_SEV_LABEL[bucket]} findings  ({self._counts[bucket]})"
        if bucket == _NORESULT:
            return f"Checked, no results  ({self._clear_n})"
        return f"Candidate queries, not run  ({self._cand_n})"

    def _reorder_groups(self) -> None:
        order = _SEV_ORDER + [_NORESULT, _CANDIDATE]
        present = [b for b in order if b in self._groups]
        for b in present:
            idx = self._tree.indexOfTopLevelItem(self._groups[b])
            if idx >= 0:
                self._tree.takeTopLevelItem(idx)
        for b in present:
            self._tree.addTopLevelItem(self._groups[b])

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
            w.writerow(["found", "severity", "category", "hits", "mode", "query",
                        "result_link"])
            for d in self._dorks:
                links = [r.get("link", "") for r in (d.get("results") or [])] or [""]
                for link in links:
                    w.writerow([d.get("found"), d.get("severity"), d.get("category"),
                                d.get("hits"), d.get("mode"), d.get("query"), link])

    def _export_html(self, path: str) -> None:
        rows = []
        for d in sorted(self._dorks, key=lambda x: (not x.get("found"),
                        _SEV_ORDER.index(x.get("severity", "info"))
                        if x.get("severity") in _SEV_ORDER else 9)):
            col = theme.SEV.get(d.get("severity", "info"), "#888")
            state = ("FINDING" if d.get("found") else
                     "no results" if d.get("mode") == "searched" else "NOT RUN")
            res = "".join(
                f"<li><a href='{r.get('link','')}'>{r.get('title','') or r.get('link','')}</a></li>"
                for r in (d.get("results") or []))
            rows.append(
                f"<tr><td>{state}</td>"
                f"<td style='color:{col};font-weight:700'>{d.get('severity','').upper()}</td>"
                f"<td>{d.get('category','')}</td><td>{d.get('hits',0)}</td>"
                f"<td><code>{d.get('query','')}</code></td><td><ul>{res}</ul></td></tr>")
        html = (
            "<html><head><meta charset='utf-8'><style>"
            "body{background:#0b0f16;color:#cfe;font-family:monospace;padding:20px}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #223;"
            "padding:6px;text-align:left;vertical-align:top}a{color:#2fe0b0}"
            "</style></head><body><h2>TOP RECON, Google Dork Results</h2>"
            "<table><tr><th>State</th><th>Severity</th><th>Category</th><th>Hits</th>"
            "<th>Dork</th><th>Results</th></tr>" + "".join(rows) + "</table></body></html>")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
