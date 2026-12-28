"""
VORAX CVE/finding-type → adapter mapping.

Maps a finding's identifier (a CVE id, or a generic vulnerability class
like "sqli-generic") to which registered adapters can detect, verify,
or exploit it. This is pure data lookup — never an AI decision — so a
finding is routed to its next-stage adapter deterministically.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel

from core.registry import get_adapter


class AdapterMapEntry(BaseModel):
    detect_adapter: Optional[str] = None
    verify_adapter: Optional[str] = None
    exploit_adapter: Optional[str] = None
    exploit_requires_signoff: bool = True


class AdapterMap:
    def __init__(self, mapping: dict[str, AdapterMapEntry]):
        self._mapping = mapping

    @classmethod
    def from_yaml(cls, path: str | Path) -> "AdapterMap":
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        return cls({key: AdapterMapEntry(**val) for key, val in raw.items()})

    def entry_for(self, finding_key: str) -> Optional[AdapterMapEntry]:
        return self._mapping.get(finding_key)

    def verify_target(self, finding_key: str) -> Optional[str]:
        entry = self.entry_for(finding_key)
        return entry.verify_adapter if entry else None

    def exploit_target(self, finding_key: str) -> Optional[str]:
        entry = self.entry_for(finding_key)
        return entry.exploit_adapter if entry else None

    def validate_adapters_exist(self) -> list[str]:
        """Sanity check at load time: every adapter name referenced here
        must actually be registered in THIS process. Returns a list of
        problems (empty if clean) rather than raising, since it's normal
        for this to flag not-yet-built Phase 3 adapters during development."""
        problems: list[str] = []
        for key, entry in self._mapping.items():
            for field_name in ("detect_adapter", "verify_adapter", "exploit_adapter"):
                name = getattr(entry, field_name)
                if name is None:
                    continue
                try:
                    get_adapter(name)
                except KeyError:
                    problems.append(f"'{key}'.{field_name} references unknown adapter '{name}'")
        return problems
