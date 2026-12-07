"""
Finding validation, assigns a confidence/validation state to each vulnerability
so the map distinguishes *confirmed* findings from *probable* (version-based)
ones. Passive and non-destructive: it reasons only about a finding's provenance
and never sends a new request to the target, actual live confirmation is a
read-only safe-PoC that happens only on explicit human approval elsewhere.
"""

from __future__ import annotations

import time

from core.entities import Entity, EntityType
from core.transforms import Emit, ModuleStatus, Transform, TransformContext


class ValidationTransform(Transform):
    name = "validate"
    display = "Finding Validation"
    category = "Validation"
    input_types = (EntityType.VULNERABILITY,)
    output_types = ()
    active = False
    timeout = 10.0

    def availability(self, settings):
        return ModuleStatus.IDLE

    async def run(self, entity: Entity, ctx: TransformContext) -> list[Emit]:
        via = str(entity.data.get("via", ""))
        validated = bool(entity.data.get("validated"))
        if validated:
            # Nuclei / dalfox / testssl actually probed and matched.
            state, conf = "confirmed", 0.95
        elif via in ("cve-correlation", "grype"):
            # Version / dependency based, real but possibly already patched.
            state, conf = "probable", 0.6
        else:
            state, conf = "unconfirmed", 0.4
        entity.data["validation_state"] = state
        entity.data["confidence"] = conf
        entity.data.setdefault("validated_at", time.time())
        return []
