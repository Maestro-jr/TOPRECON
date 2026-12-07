"""
TOP RECON, AI orchestration layer.

An LLM (Anthropic Claude) reasons *on top of* the recon/vuln/validation pipeline:
it triages and de-duplicates findings, filters likely false positives, suggests
what to run next, and writes the natural-language pentest report.

The layer is strictly ADVISORY and human-in-the-loop, consistent with the rest
of the tool:
  * It never runs a transform, approves an exploit candidate, or takes any
    action, it only produces text/suggestions a human then acts on.
  * It only ever sees a **redacted** summary of the scan. Secret/credential
    values are withheld; the model receives finding categories, hosts and
    counts, never the sensitive material itself.
  * It degrades gracefully: with no ``ANTHROPIC_API_KEY`` (or no ``anthropic``
    SDK installed) the module reports "Needs Key" / "Not Installed" and the
    report generator falls back to a deterministic template.
"""

from __future__ import annotations

from .orchestrator import Orchestrator, AiError

__all__ = ["Orchestrator", "AiError"]
