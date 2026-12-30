"""Run with: pytest tests/test_adapter_map.py"""
import core.adapters.full_imports  # noqa: F401

from core.adapter_map import AdapterMap

MAP_PATH = "config/adapter_map.yaml"


def test_loads_from_yaml():
    m = AdapterMap.from_yaml(MAP_PATH)
    assert m.entry_for("open-service-generic") is not None


def test_detect_adapter_resolves_to_registered_nmap():
    m = AdapterMap.from_yaml(MAP_PATH)
    entry = m.entry_for("open-service-generic")
    assert entry.detect_adapter == "nmap"


def test_unknown_finding_key_returns_none():
    m = AdapterMap.from_yaml(MAP_PATH)
    assert m.entry_for("not-a-real-finding-type") is None


def test_validate_resolves_cleanly_now_everything_is_built():
    # As of Phase 6 batch 2, every adapter referenced in the map
    # (nmap, nuclei, sqlmap_verify/exploit, commix_verify/exploit)
    # actually exists — this should come back clean, with nothing
    # flagged. This test previously asserted the OPPOSITE (specific
    # adapters missing) at earlier phases; update expectations here
    # again if adapter_map.yaml grows new not-yet-built references.
    m = AdapterMap.from_yaml(MAP_PATH)
    problems = m.validate_adapters_exist()
    assert problems == [], f"unexpected unresolved adapter references: {problems}"


def test_cmdi_generic_resolves():
    m = AdapterMap.from_yaml(MAP_PATH)
    entry = m.entry_for("cmdi-generic")
    assert entry.verify_adapter == "commix_verify"
    assert entry.exploit_adapter == "commix_exploit"
