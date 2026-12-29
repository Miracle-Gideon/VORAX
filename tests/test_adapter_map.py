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


def test_validate_flags_remaining_unbuilt_adapters():
    # sqli-generic references nuclei/sqlmap_verify/sqlmap_exploit.
    # As of Phase 3, nuclei is built and must resolve cleanly — only
    # the still-unbuilt sqlmap adapters should be flagged.
    m = AdapterMap.from_yaml(MAP_PATH)
    problems = m.validate_adapters_exist()
    assert any("sqlmap_verify" in p for p in problems)
    assert any("sqlmap_exploit" in p for p in problems)
    assert not any("nuclei" in p for p in problems), "nuclei is built now — should resolve cleanly"
    assert not any("open-service-generic" in p and "nmap" in p for p in problems)
