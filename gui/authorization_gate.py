"""
TOP RECON authorization gate.

Mandatory startup dialog. No scan module can run until the operator (1) enters
the target organization or domain and (2) attests ownership or written
authorization. The attestation is written to the audit log before the main
window opens. Active scanning (tools that directly touch the target) requires a
second, separate confirmation here. House style: sections, plain rows, sentence
case, the accent on the one primary action only.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from PyQt6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QHBoxLayout,
                             QLineEdit, QPushButton, QWidget)

from gui import theme
from gui import uikit as uik
from gui.widgets.dialog import FramelessDialog
from transforms.common import apex_domain, is_valid_domain
from audit.attestation import record_attestation, record_event


@dataclass
class GateResult:
    target: str
    apex: str
    scope_note: str
    active_scan: bool
    dork_scan: bool = False
    seed_kind: str = "domain"          # domain | mobile | desktop
    scope_domains: list = field(default_factory=list)


class AuthorizationGate(FramelessDialog):
    def __init__(self, settings, parent: Optional[QWidget] = None):
        super().__init__(parent, title="TOP RECON, authorization gate", width=600)
        self._settings = settings
        self._result: Optional[GateResult] = None
        self._build()

    def _build(self) -> None:
        root = self.body
        root.setSpacing(16)

        root.addWidget(uik.title("Authorize a scan"))
        intro = uik.caption(
            "TOP RECON maps an organization's own external attack surface: domains, "
            "DNS, certificates, exposed services, cloud and code leaks, and "
            "brand-impersonation domains. It performs no person targeting. You must "
            "own the target or hold written authorization to test it.", theme.TEXT)
        intro.setWordWrap(True)
        root.addWidget(intro)

        target = uik.Section("Target")
        trow = QHBoxLayout(); trow.setSpacing(10)
        trow.addWidget(uik.label("Type"))
        self._kind = QComboBox()
        self._kind.addItem("Domain or website", "domain")
        self._kind.addItem("Mobile app (APK or IPA)", "mobile")
        self._kind.addItem("Desktop app (binary)", "desktop")
        self._kind.currentIndexChanged.connect(self._on_kind_changed)
        trow.addWidget(self._kind, 1)
        target.add(trow)

        self._target_label = uik.label("Target organization or domain")
        target.add(self._target_label)
        frow = QHBoxLayout(); frow.setSpacing(8)
        self._target = QLineEdit()
        self._target.setPlaceholderText("example.com")
        self._target.textChanged.connect(self._validate)
        self._target.returnPressed.connect(self._on_authorize)
        self._browse = QPushButton("Browse"); self._browse.setVisible(False)
        self._browse.clicked.connect(self._on_browse)
        frow.addWidget(self._target, 1); frow.addWidget(self._browse)
        target.add(frow)

        target.add(uik.label("Scope note (engagement reference or ticket, optional)"))
        self._scope = QLineEdit()
        self._scope.setPlaceholderText("e.g. Q3 external assessment, authorized by CISO")
        target.add(self._scope)

        self._scope_lbl = uik.label(
            "Org domains in scope, comma separated (app pivots, optional)")
        self._scope_lbl.setVisible(False)
        target.add(self._scope_lbl)
        self._scope_domains = QLineEdit()
        self._scope_domains.setPlaceholderText(
            "acme.com, acme.io    (blank: first-party apexes auto-detected)")
        self._scope_domains.setVisible(False)
        target.add(self._scope_domains)
        root.addWidget(target)

        auth = uik.Section("Authorization")
        self._attest = QCheckBox(
            "I confirm I own this target or have written authorization to test it.")
        self._attest.stateChanged.connect(self._validate)
        auth.add(self._attest)
        self._active = QCheckBox(
            "Also authorize active scanning (Nmap, live HTTP probing, brute force). "
            "These directly touch the target.")
        auth.add(self._active)
        self._dork = QCheckBox(
            "Also run Google dorks (passive search-engine exposure discovery). "
            "Results stream to the Dorks page, ranked by severity.")
        auth.add(self._dork)
        root.addWidget(auth)

        self._hint = uik.caption("", theme.ERRORC)
        root.addWidget(self._hint)

        btns = QHBoxLayout(); btns.addStretch()
        cancel = QPushButton("Exit"); cancel.clicked.connect(self.reject)
        self._go = QPushButton("Authorize and launch"); self._go.setObjectName("primary")
        self._go.setEnabled(False); self._go.clicked.connect(self._on_authorize)
        btns.addWidget(cancel); btns.addWidget(self._go)
        root.addLayout(btns)

        warn = uik.caption(
            "Unauthorized use is illegal and strictly prohibited.", theme.ERRORC)
        root.addWidget(warn)

    def _on_kind_changed(self) -> None:
        kind = self._kind.currentData()
        is_app = kind in ("mobile", "desktop")
        self._browse.setVisible(is_app)
        self._scope_lbl.setVisible(is_app)
        self._scope_domains.setVisible(is_app)
        if kind == "domain":
            self._target_label.setText("Target organization or domain")
            self._target.setPlaceholderText("example.com")
        elif kind == "mobile":
            self._target_label.setText("Mobile app file (APK or IPA)")
            self._target.setPlaceholderText("path to app.apk or app.ipa")
        else:
            self._target_label.setText("Desktop app file (binary or installer)")
            self._target.setPlaceholderText("path to app.exe, .AppImage or .asar")
        self._validate()

    def _on_browse(self) -> None:
        kind = self._kind.currentData()
        filt = ("Mobile apps (*.apk *.ipa *.xapk);;All files (*)" if kind == "mobile"
                else "Desktop apps (*.exe *.msi *.dmg *.AppImage *.asar *.zip);;All files (*)")
        path, _ = QFileDialog.getOpenFileName(self, "Select app file", "", filt)
        if path:
            self._target.setText(path)

    def _valid_target(self) -> bool:
        kind = self._kind.currentData()
        val = self._target.text().strip()
        if kind == "domain":
            return is_valid_domain(val.lower())
        return bool(val) and os.path.isfile(val)

    def _validate(self) -> None:
        val = self._target.text().strip()
        ok = self._valid_target() and self._attest.isChecked()
        if val and not self._valid_target():
            self._hint.setText("Enter a valid domain."
                               if self._kind.currentData() == "domain"
                               else "File not found, pick a valid app file.")
        elif not self._attest.isChecked():
            self._hint.setText("You must attest authorization to proceed.")
        else:
            self._hint.setText("")
        self._go.setEnabled(ok)

    def _on_authorize(self) -> None:
        if not (self._valid_target() and self._attest.isChecked()):
            self._validate()
            return
        kind = self._kind.currentData()
        val = self._target.text().strip()
        if kind == "domain":
            target = val.lower(); apex = apex_domain(target)
        else:
            target = val; apex = os.path.basename(val)
        scope_domains = [d.strip().lower() for d in self._scope_domains.text().split(",")
                         if d.strip()]
        active = self._active.isChecked()
        record_attestation(self._settings.audit_dir, target,
                           self._scope.text().strip(), active)
        record_event(self._settings.audit_dir, "scan_authorized",
                     f"kind={kind} active={active}", target)
        self._result = GateResult(target=target, apex=apex,
                                  scope_note=self._scope.text().strip(),
                                  active_scan=active,
                                  dork_scan=self._dork.isChecked(),
                                  seed_kind=kind, scope_domains=scope_domains)
        self.accept()

    def result(self) -> Optional[GateResult]:
        return self._result
