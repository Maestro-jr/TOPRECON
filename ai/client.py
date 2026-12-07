"""
Thin, defensive wrapper around the Anthropic Claude SDK.

Everything the rest of the AI layer needs from the model goes through
:meth:`AiClient.complete`. The wrapper is deliberately small and version-tolerant
so an unknown ``anthropic`` release still works: it uses only the stable
``messages.stream`` surface, streams (for timeout safety on long reports), and
pulls text out of the final message.

Configuration:
  * ``ANTHROPIC_API_KEY``, via the in-app API Keys dialog or the environment.
  * ``TOPRECON_AI_MODEL``, optional model override; defaults to ``claude-opus-5``.
"""

from __future__ import annotations

import importlib.util
import os

# Presence check only, the SDK is optional; the module degrades to
# "Not Installed" when it is absent.
_HAVE_SDK = importlib.util.find_spec("anthropic") is not None

# Latest, most capable Claude model (see the Anthropic model catalogue). Kept as
# the default per Anthropic guidance; overridable for cost/latency tuning.
_DEFAULT_MODEL = "claude-opus-5"


class AiClient:
    """Stateless-per-call client. Reads the key lazily so a key entered mid-session
    (via the API Keys dialog) is picked up on the next call with no restart."""

    def __init__(self, settings) -> None:
        self._settings = settings
        self._model = os.environ.get("TOPRECON_AI_MODEL", "").strip() or _DEFAULT_MODEL

    # -- availability -------------------------------------------------------
    def _key(self) -> str:
        try:
            return self._settings.get_key("anthropic")
        except Exception:  # noqa: BLE001
            return ""

    def status(self) -> str:
        if not _HAVE_SDK:
            return "Not Installed"
        if not self._key():
            return "Needs Key"
        return "Ready"

    def available(self) -> bool:
        return _HAVE_SDK and bool(self._key())

    @property
    def model(self) -> str:
        return self._model

    # -- inference ----------------------------------------------------------
    def complete(self, system: str, user: str, max_tokens: int = 8000) -> str:
        """Run one request and return the model's text. Raises on any failure so
        the caller can present a clean message. Blocking, call off the UI thread."""
        if not _HAVE_SDK:
            raise RuntimeError("The 'anthropic' package is not installed.")
        key = self._key()
        if not key:
            raise RuntimeError("No ANTHROPIC_API_KEY set (add it in API Keys).")
        import anthropic
        client = anthropic.Anthropic(api_key=key)
        # Stream so large reports never hit the SDK's non-streaming timeout guard;
        # adaptive thinking lets the model reason as much as the task needs.
        with client.messages.stream(
            model=self._model,
            max_tokens=max_tokens,
            system=system,
            thinking={"type": "adaptive"},
            messages=[{"role": "user", "content": user}],
        ) as stream:
            msg = stream.get_final_message()
        parts = [getattr(b, "text", "") for b in msg.content
                 if getattr(b, "type", "") == "text"]
        return "".join(parts).strip()
