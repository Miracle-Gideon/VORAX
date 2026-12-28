"""
VORAX adapter registry — the FULL registry, every adapter, every tier.

This module itself is harmless to import anywhere: it's just an empty
dict and some functions until adapter modules import themselves into
it. The actual safety boundary is which adapter MODULES get imported
in a given process — see core/adapters/agent_safe_imports.py (Tier 0/1
only) vs core/adapters/full_imports.py (everything). The agent
process's entrypoint must only ever import agent_safe_imports; it must
never import full_imports or any individual Tier 2 adapter module.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from core.adapters.base import AdapterMeta, BaseAdapter
from core.schemas.finding import Stage


class Tier(str, Enum):
    ADVISORY = "tier0_advisory"    # the agent's own explain/summarize functions — not adapters
    EXECUTION = "tier1_execution"  # agent may call directly: recon, detect, verify stages
    EXPLOIT = "tier2_exploit"      # human shell only — never in the agent process's import graph


def tier_for_stage(stage: Stage) -> Tier:
    return Tier.EXPLOIT if stage == Stage.EXPLOIT else Tier.EXECUTION


@dataclass
class RegisteredAdapter:
    meta: AdapterMeta
    adapter_cls: type[BaseAdapter]
    tier: Tier


_REGISTRY: dict[str, RegisteredAdapter] = {}


def register_adapter(adapter_cls: type[BaseAdapter]) -> type[BaseAdapter]:
    """Class decorator — adapters self-register the moment their module
    is imported. This is precisely why import boundaries matter: an
    adapter that is never imported is never in this dict, in this
    process, at all."""
    meta = adapter_cls.meta
    if meta.name in _REGISTRY:
        raise ValueError(f"adapter name collision: '{meta.name}' is already registered")
    _REGISTRY[meta.name] = RegisteredAdapter(
        meta=meta, adapter_cls=adapter_cls, tier=tier_for_stage(meta.stage)
    )
    return adapter_cls


def get_adapter(name: str) -> RegisteredAdapter:
    try:
        return _REGISTRY[name]
    except KeyError:
        raise KeyError(f"no adapter registered as '{name}' in this process")


def list_adapters(*, layer=None, stage=None, tier: Tier | None = None) -> list[RegisteredAdapter]:
    results = list(_REGISTRY.values())
    if layer is not None:
        results = [r for r in results if r.meta.layer == layer]
    if stage is not None:
        results = [r for r in results if r.meta.stage == stage]
    if tier is not None:
        results = [r for r in results if r.tier == tier]
    return results


def all_adapter_names() -> list[str]:
    return list(_REGISTRY.keys())
