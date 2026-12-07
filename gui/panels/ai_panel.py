"""
AI Analyst tab, the operator-facing surface for the AI orchestration layer.

Three explicit, per-action buttons (triage / suggest / report) plus a report
save. Nothing runs automatically: each click is an intentional decision to send a
*redacted* scan summary to Anthropic's API for reasoning. Results render as
Markdown. The heavy call runs off the UI thread (see the main window).
"""

from __future__ import annotations

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QTextBrowser

from gui import theme
from gui.widgets.common import Panel

_STATUS_COLOR = {
    "Ready": theme.ACCENT,
    "Needs Key": theme.QUEUED,
    "Not Installed": theme.TEXT_MUTED,
}


class AiAnalystPanel(Panel):
    triage_requested = pyqtSignal()
    suggest_requested = pyqtSignal()
    report_requested = pyqtSignal()
    save_requested = pyqtSignal()

    def __init__(self, status: str, model: str = "", parent=None):
        super().__init__("AI analyst", parent=parent)
        self._md = ""
        self._model = model

        head = QHBoxLayout(); head.setSpacing(10)
        self._status = QLabel()
        head.addWidget(self._status)
        head.addStretch()
        self._triage = self._tool("Triage & de-dupe", self.triage_requested)
        self._suggest = self._tool("Suggest next steps", self.suggest_requested)
        self._report = self._tool("Generate report", self.report_requested)
        self._save = self._tool("Save report", self.save_requested)
        self._save.setEnabled(False)
        for b in (self._triage, self._suggest, self._report, self._save):
            head.addWidget(b)
        self.body.addLayout(head)

        note = QLabel(
            "AI analysis sends a REDACTED summary of findings (hosts, categories "
            "and counts, never secret values) to Anthropic for reasoning. It is "
            "advisory only: it never runs a scan or approves an exploit.")
        note.setWordWrap(True)
        note.setStyleSheet(f"color:{theme.TEXT_MUTED}; font-family:{theme.FONT_UI};"
                           " font-size:11px;")
        self.body.addWidget(note)

        self._view = QTextBrowser(); self._view.setOpenExternalLinks(True)
        self._view.setStyleSheet(
            f"background:{theme.BG_PANEL}; color:{theme.TEXT};"
            f" font-family:{theme.FONT_UI}; font-size:12px; border:none;")
        self._view.setMarkdown(
            "Select an action above.\n\n"
            "- **Triage & de-dupe**, rank findings, flag likely false positives, "
            "cluster duplicates.\n"
            "- **Suggest next steps**, advisory recommendations for what to run "
            "next.\n"
            "- **Generate report**, a natural-language pentest report "
            "(works without a key using a built-in template).")
        self.body.addWidget(self._view, 1)

        self.set_status(status)

    # -- helpers ------------------------------------------------------------
    def _tool(self, text: str, signal) -> QPushButton:
        b = QPushButton(text); b.setObjectName("graphTool")
        b.clicked.connect(signal)
        return b

    def set_status(self, status: str, model: str = "") -> None:
        if model:
            self._model = model
        colour = _STATUS_COLOR.get(status, theme.TEXT_MUTED)
        suffix = f"  ({self._model})" if (status == "Ready" and self._model) else ""
        self._status.setText(f"AI reasoning: {status}{suffix}")
        self._status.setStyleSheet(f"color:{colour}; font-family:{theme.FONT_MONO};"
                                   " font-size:11px; font-weight:700;")
        # Report always works (template fallback); triage/suggest need the model.
        ai_ready = status == "Ready"
        self._triage.setEnabled(ai_ready)
        self._suggest.setEnabled(ai_ready)

    def set_busy(self, kind: str) -> None:
        for b in (self._triage, self._suggest, self._report):
            b.setEnabled(False)
        label = {"triage": "Triaging findings",
                 "suggest": "Reasoning about next steps",
                 "report": "Writing the report"}.get(kind, "Working")
        self._view.setMarkdown(f"_{label}... the model is thinking._")

    def show_result(self, kind: str, markdown: str, status: str) -> None:
        self._view.setMarkdown(markdown or "_(no output)_")
        self.set_status(status)               # re-enables triage/suggest per status
        self._report.setEnabled(True)
        if kind == "report":
            self._md = markdown
            self._save.setEnabled(bool(markdown))

    def current_markdown(self) -> str:
        return self._md

    def reset(self, status: str = "") -> None:
        self._md = ""
        self._save.setEnabled(False)
        self._report.setEnabled(True)
        self._view.setMarkdown("Select an action above.")
        if status:
            self.set_status(status)
