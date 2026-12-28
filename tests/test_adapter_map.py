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


def test_validate_flags_not_yet_built_phase3_adapters():
    # sqli-generic references nuclei/sqlmap_verify/sqlmap_exploit, none of
    # which exist yet in Phase 2 — this should be flagged, not silently
    # ignored, so a real missing-adapter bug can't hide the same way later.
    m = AdapterMap.from_yaml(MAP_PATH)
    problems = m.validate_adapters_exist()
    assert any("nuclei" in p for p in problems)
    assert any("sqlmap_verify" in p for p in problems)
    assert any("sqlmap_exploit" in p for p in problems)
    # the one adapter that DOES exist (nmap) must NOT be flagged
    assert not any("open-service-generic" in p and "nmap" in p for p in problems)
