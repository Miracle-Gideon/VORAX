"""
Run with: pytest tests/test_registry.py
Requires real dependencies from requirements.txt installed.

NOTE: these tests import core.adapters.full_imports, which registers
BOTH nmap (Tier 1) and metasploit (Tier 2) adapters in THIS process.
That's expected and fine for a human-shell-style test process — the
actual agent/human isolation guarantee is covered separately in
test_agent_isolation.py, which spawns two genuinely separate
interpreters rather than relying on in-process filtering.
"""
import core.adapters.full_imports  # noqa: F401  — registers nmap + metasploit here on purpose

from core.registry import get_adapter, list_adapters, all_adapter_names, Tier
from core.schemas.finding import Stage


def test_nmap_is_registered_as_tier1():
    reg = get_adapter("nmap")
    assert reg.tier == Tier.EXECUTION
    assert reg.meta.stage == Stage.DETECT


def test_metasploit_is_registered_as_tier2():
    reg = get_adapter("metasploit")
    assert reg.tier == Tier.EXPLOIT
    assert reg.meta.stage == Stage.EXPLOIT


def test_unknown_adapter_raises_keyerror():
    import pytest
    with pytest.raises(KeyError):
        get_adapter("definitely-not-a-real-adapter")


def test_list_adapters_filters_by_tier():
    exploit_only = list_adapters(tier=Tier.EXPLOIT)
    names = [a.meta.name for a in exploit_only]
    assert "metasploit" in names
    assert "nmap" not in names


def test_all_adapter_names_includes_both():
    names = all_adapter_names()
    assert "nmap" in names
    assert "metasploit" in names
