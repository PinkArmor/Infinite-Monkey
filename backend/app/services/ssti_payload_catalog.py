"""SSTI payload families.

Human notes belong in plan/blog_ssti_ahihi.md. This module only loads the
runtime catalog. The catalog ships with no families, so the active loop has
nothing to send.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

CATALOG_PATH = Path(__file__).with_name("ssti_payload_catalog.json")


class SstiPayloadCatalogError(ValueError):
    """Raised when the SSTI catalog file is missing or malformed."""


@dataclass(frozen=True)
class SstiPayloadFamily:
    family_id: str
    engine: str
    purpose: str
    payloads: tuple[str, ...]


def load_families(path: Path | None = None) -> tuple[SstiPayloadFamily, ...]:
    catalog_path = path or CATALOG_PATH
    try:
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SstiPayloadCatalogError(
            "SSTI payload catalog could not be read."
        ) from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("families"), list):
        raise SstiPayloadCatalogError("SSTI payload catalog needs a families list.")
    families: list[SstiPayloadFamily] = []
    for item in raw["families"]:
        if not isinstance(item, dict):
            raise SstiPayloadCatalogError("Each SSTI family must be an object.")
        family_id = item.get("family_id")
        payloads = item.get("payloads")
        if not isinstance(family_id, str) or not family_id:
            raise SstiPayloadCatalogError("Each SSTI family needs a family_id.")
        if not isinstance(payloads, list) or not all(
            isinstance(payload, str) and payload for payload in payloads
        ):
            raise SstiPayloadCatalogError("Each SSTI family needs payload strings.")
        families.append(
            SstiPayloadFamily(
                family_id=family_id,
                engine=str(item.get("engine") or ""),
                purpose=str(item.get("purpose") or ""),
                payloads=tuple(payloads),
            )
        )
    return tuple(families)
