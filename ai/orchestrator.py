"""
AI orchestrator, turns the recon graph + findings into LLM-reasoned outputs.

Three capabilities, all advisory and human-in-the-loop:

  * :meth:`triage_markdown`: de-dupe, rank, and false-positive-filter findings.
  * :meth:`suggest_markdown`: recommend what to run next (a human decides).
  * :meth:`report_markdown`: write the natural-language pentest report; falls
    back to a deterministic template when the model is unavailable.

Privacy: the model is only ever shown :func:`build_digest`, a compact, redacted
JSON summary. Secret/credential values are stripped before egress.
"""

from __future__ import annotations

import json
import re
import time

from core.entities import EntityType, ENTITY_META
from core.risk import summarize
from .client import AiClient


class AiError(RuntimeError):
    pass


# Finding categories whose value/detail may contain sensitive material we must
# never send to an external model.
_SENSITIVE = ("secret", "credential", "leaked", "breach")

_SYSTEM = (
    "You are a senior offensive-security analyst assisting on an AUTHORIZED "
    "attack-surface assessment. You reason about reconnaissance and validation "
    "findings that another tool has already gathered. You are strictly advisory: "
    "you never execute anything and never instruct the operator to perform "
    "destructive, disruptive, or unauthorized actions (no DoS, no using leaked "
    "credentials, no data exfiltration, no attacking out-of-scope hosts). Work "
    "only from the data you are given, never invent hosts, findings, CVEs, or "
    "numbers. When a finding still needs live confirmation, say so plainly."
)


def _host_only(value: str) -> str:
    v = (value or "").strip()
    m = re.match(r"[a-z][a-z0-9+.-]*://([^/\s]+)", v, re.I)
    if m:
        return m.group(1)
    return v.split("/")[0][:120]


def _redact(f) -> dict:
    """Project a Finding into a compact, egress-safe dict."""
    category = f.category
    value = f.entity_value
    detail = f.detail
    if any(s in category.lower() for s in _SENSITIVE):
        # Keep the host so the model can reason about *where*, drop the secret.
        value = _host_only(value)
        detail = "[redacted, sensitive value withheld from AI summary]"
    return {
        "severity": f.severity,
        "category": category,
        "entity": value[:160],
        "detail": (detail or "")[:240],
        "mitre": f.mitre_id,
        "priority": round(float(f.priority or 0.0), 1),
    }


def build_digest(graph, findings, meta: dict, cap: int = 120) -> dict:
    """A compact, redacted, JSON-able summary of the scan for the model."""
    counts = {ENTITY_META[t].label: n
              for t, n in graph.counts_by_type().items() if n}
    top = list(findings)[:cap]
    return {
        "target": meta.get("target"),
        "apex": meta.get("apex"),
        "active_scan": bool(meta.get("active_scan")),
        "total_entities": len(graph),
        "entity_counts": counts,
        "severity_totals": summarize(list(findings)),
        "findings": [_redact(f) for f in top],
        "findings_omitted": max(0, len(list(findings)) - len(top)),
    }


def _digest_json(digest: dict) -> str:
    # Bound the prompt so a huge scan can't blow the context/token budget.
    return json.dumps(digest, indent=2, default=str)[:24000]


class Orchestrator:
    def __init__(self, settings) -> None:
        self._client = AiClient(settings)

    def status(self) -> str:
        return self._client.status()

    def available(self) -> bool:
        return self._client.available()

    @property
    def model(self) -> str:
        return self._client.model

    # -- triage / de-dupe / false-positive filtering ------------------------
    def triage_markdown(self, graph, findings, meta: dict) -> str:
        if not self._client.available():
            return _needs_key("Finding triage")
        digest = build_digest(graph, findings, meta)
        user = (
            "Triage the findings in this scan digest. For EACH finding decide a "
            "verdict, one of: confirmed_worth_testing, likely_false_positive, "
            "duplicate, informational, with a confidence 0.0-1.0 and a one-line "
            "reason. Cluster obvious duplicates. Do NOT add findings that are not "
            "in the digest.\n\n"
            "Return ONLY JSON of this shape:\n"
            '{"summary": "<2-3 sentence triage overview>", '
            '"triage": [{"entity": "...", "category": "...", "verdict": "...", '
            '"confidence": 0.0, "note": "..."}]}\n\n'
            f"SCAN DIGEST:\n{_digest_json(digest)}"
        )
        text = self._complete(user, max_tokens=8000)
        data = _extract_json(text)
        if not data or "triage" not in data:
            return f"### AI Triage\n\n{text}"
        return _triage_to_md(data)

    # -- what to run next ---------------------------------------------------
    def suggest_markdown(self, graph, findings, meta: dict) -> str:
        if not self._client.available():
            return _needs_key("Next-step suggestions")
        digest = build_digest(graph, findings, meta)
        user = (
            "Given this scan digest, recommend the next reconnaissance / "
            "validation steps that would most improve coverage or confirm "
            "high-priority findings. These are ADVISORY, the operator decides "
            "whether to run them and does so under their own authorization. Do "
            "not recommend destructive or unauthorized actions.\n\n"
            "Return ONLY JSON:\n"
            '{"next_steps": [{"action": "...", "rationale": "...", '
            '"priority": "high|medium|low"}]}\n\n'
            f"SCAN DIGEST:\n{_digest_json(digest)}"
        )
        text = self._complete(user, max_tokens=6000)
        data = _extract_json(text)
        if not data or "next_steps" not in data:
            return f"### Suggested Next Steps\n\n{text}"
        return _steps_to_md(data)

    # -- natural-language report (always succeeds) --------------------------
    def report_markdown(self, graph, findings, meta: dict) -> str:
        digest = build_digest(graph, findings, meta)
        if not self._client.available():
            return template_report(graph, findings, meta, note=(
                f"> _AI narrative unavailable ({self.status()}). Add an "
                "`ANTHROPIC_API_KEY` in **API Keys** for a written report._"))
        user = (
            "Write a professional AUTHORIZED attack-surface / penetration-test "
            "report in GitHub-flavored Markdown, based only on this scan digest. "
            "Use these sections:\n"
            "1. Executive Summary\n"
            "2. Scope & Authorization\n"
            "3. Methodology (recon -> vulnerability intelligence -> validation)\n"
            "4. Key Findings, grouped by severity; for each give impact and a "
            "concrete remediation. Note where active confirmation is still needed.\n"
            "5. Attack-Surface Overview (entity counts)\n"
            "6. Prioritized Remediation Plan\n"
            "7. Appendix: MITRE ATT&CK reconnaissance mapping\n\n"
            "Be accurate to the data; never fabricate hosts, findings, or figures.\n\n"
            f"SCAN DIGEST:\n{_digest_json(digest)}"
        )
        text = self._complete(user, max_tokens=16000)
        header = (f"<!-- TOP RECON AI report · model={self.model} · "
                  f"{time.strftime('%Y-%m-%d %H:%M:%S')} -->\n\n")
        return header + text

    # -- internals ----------------------------------------------------------
    def _complete(self, user: str, max_tokens: int) -> str:
        try:
            return self._client.complete(_SYSTEM, user, max_tokens=max_tokens)
        except Exception as exc:  # noqa: BLE001
            raise AiError(f"{type(exc).__name__}: {exc}") from exc


# --------------------------------------------------------------------------- #
# Rendering helpers (pure) + deterministic fallback report.
# --------------------------------------------------------------------------- #

def _needs_key(feature: str) -> str:
    return (f"### {feature}\n\n"
            "AI reasoning is not configured. Add an `ANTHROPIC_API_KEY` in the "
            "**API Keys** dialog (or the environment) to enable triage, "
            "suggestions, and AI-written reports.")


def _extract_json(text: str):
    """Tolerantly pull the first JSON object out of a model response."""
    if not text:
        return None
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    blob = fence.group(1) if fence else None
    if blob is None:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            blob = text[start:end + 1]
    if not blob:
        return None
    try:
        return json.loads(blob)
    except Exception:  # noqa: BLE001
        return None


_VERDICT_LABEL = {
    "confirmed_worth_testing": "✅ worth testing",
    "likely_false_positive": "⚠ likely false positive",
    "duplicate": "↩ duplicate",
    "informational": "· informational",
}


def _triage_to_md(data: dict) -> str:
    out = ["### AI Triage", "", data.get("summary", "").strip(), "",
           "| Verdict | Confidence | Finding | Note |",
           "|---|---|---|---|"]
    for row in data.get("triage", []):
        verdict = _VERDICT_LABEL.get(str(row.get("verdict", "")),
                                     str(row.get("verdict", "?")))
        try:
            conf = f"{float(row.get('confidence', 0)):.0%}"
        except Exception:  # noqa: BLE001
            conf = "-"
        cat = str(row.get("category", "")).strip()
        ent = str(row.get("entity", "")).strip()
        finding = f"{cat}, `{ent}`" if ent else cat
        note = str(row.get("note", "")).replace("|", "\\|").strip()
        out.append(f"| {verdict} | {conf} | {finding} | {note} |")
    return "\n".join(out)


_PRIO_ORDER = {"high": 0, "medium": 1, "low": 2}


def _steps_to_md(data: dict) -> str:
    steps = sorted(data.get("next_steps", []),
                   key=lambda s: _PRIO_ORDER.get(str(s.get("priority", "")).lower(), 3))
    out = ["### Suggested Next Steps",
           "_Advisory only, you decide what to run, under your own authorization._",
           ""]
    for s in steps:
        prio = str(s.get("priority", "")).upper() or "-"
        action = str(s.get("action", "")).strip()
        why = str(s.get("rationale", "")).strip()
        out.append(f"- **[{prio}] {action}**  \n  {why}")
    return "\n".join(out)


def template_report(graph, findings, meta: dict, note: str = "") -> str:
    """Deterministic Markdown report, used when the model is unavailable so the
    'Generate report' action always produces something."""
    fs = list(findings)
    sev = summarize(fs)
    target = meta.get("target", "-")
    gen = time.strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "# TOP RECON Attack-Surface Report",
        f"**Target:** {target}  ·  **Generated:** {gen}",
        "",
    ]
    if note:
        lines += [note, ""]
    lines += [
        "## Summary",
        f"- Entities discovered: **{len(graph)}**",
        f"- Findings: **{len(fs)}** "
        f"(critical {sev.get('critical',0)}, high {sev.get('high',0)}, "
        f"medium {sev.get('medium',0)}, low {sev.get('low',0)})",
        "",
        "## Findings",
        "",
        "| Severity | Category | Entity | Detail |",
        "|---|---|---|---|",
    ]
    for f in fs:
        detail = (f.detail or "")
        if any(s in f.category.lower() for s in _SENSITIVE):
            detail = "[redacted]"
        detail = detail.replace("|", "\\|")[:160]
        ent = str(f.entity_value).replace("|", "\\|")[:120]
        lines.append(f"| {f.severity.upper()} | {f.category} | `{ent}` | {detail} |")
    if not fs:
        lines.append("| - | No findings flagged. | - | - |")

    subs = [e.value for e in graph.entities(EntityType.SUBDOMAIN)][:40]
    if subs:
        lines += ["", f"## Discovered Subdomains ({len(subs)} shown)", ""]
        lines += [f"- `{s}`" for s in subs]
    return "\n".join(lines)
