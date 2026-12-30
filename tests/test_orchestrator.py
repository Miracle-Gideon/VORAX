"""Run with: pytest tests/test_orchestrator.py"""
import asyncio
import os
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

import core.adapters.full_imports  # noqa: F401

from core.audit import AuditLogger
from core.orchestrator import Orchestrator, TierDenied
from core.scope_gate import ScopeDenied
from core.schemas.scope import ScopeFile, ScopeTargets


def make_scope(**overrides):
    now = datetime.now(timezone.utc)
    defaults = dict(
        engagement_id="eng-test",
        authorized_by="Jane Doe",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(days=1),
        targets=ScopeTargets(domains=["acme.com", "*.acme.com"], ip_ranges=[], excluded=[]),
        allowed_stages=["recon", "detect", "verify"],  # no "exploit" — on purpose
    )
    defaults.update(overrides)
    return ScopeFile(**defaults)


@pytest.fixture
def orchestrator():
    tmp = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
    return Orchestrator(scope=make_scope(), audit=AuditLogger(tmp))


def test_human_can_run_tier1_adapter(orchestrator, monkeypatch):
    from core.adapters.devices.nmap import NmapAdapter

    async def fake(*a, **k):
        return ("", "", 0)

    monkeypatch.setattr(NmapAdapter, "_run_subprocess", fake)
    findings = asyncio.run(orchestrator.run_module("nmap", "shop.acme.com", actor="human"))
    assert isinstance(findings, list)


def test_agent_can_run_tier1_adapter(orchestrator, monkeypatch):
    from core.adapters.devices.nmap import NmapAdapter

    async def fake(*a, **k):
        return ("", "", 0)

    monkeypatch.setattr(NmapAdapter, "_run_subprocess", fake)
    findings = asyncio.run(orchestrator.run_module("nmap", "shop.acme.com", actor="agent"))
    assert isinstance(findings, list)


def test_agent_blocked_from_tier2_even_though_orchestrator_has_it_registered(orchestrator):
    # This process imported full_imports.py — metasploit IS registered
    # here. The tier check must still stop the agent actor regardless.
    with pytest.raises(TierDenied):
        asyncio.run(
            orchestrator.run_module(
                "metasploit", "shop.acme.com", actor="agent", resource_script="/tmp/fake.rc"
            )
        )


def test_human_still_blocked_by_scope_gate_for_exploit_stage(orchestrator):
    # allowed_stages has no "exploit" in this scope — the human actor
    # is blocked too, by a completely independent check.
    with pytest.raises(ScopeDenied):
        asyncio.run(
            orchestrator.run_module(
                "metasploit", "shop.acme.com", actor="human", resource_script="/tmp/fake.rc"
            )
        )


def test_out_of_scope_target_blocked_for_any_actor(orchestrator, monkeypatch):
    from core.adapters.devices.nmap import NmapAdapter

    async def fake(*a, **k):
        return ("", "", 0)

    monkeypatch.setattr(NmapAdapter, "_run_subprocess", fake)
    with pytest.raises(ScopeDenied):
        asyncio.run(orchestrator.run_module("nmap", "evil.com", actor="human"))


def test_unknown_adapter_raises_keyerror(orchestrator):
    with pytest.raises(KeyError):
        asyncio.run(orchestrator.run_module("not-a-real-adapter", "shop.acme.com"))


def test_amass_discovered_subdomains_get_recomputed_scope_status(orchestrator, monkeypatch):
    from core.adapters.sites.amass import AmassAdapter

    sample_output = "shop.acme.com\nevil-external.com\n"

    async def fake(*a, **k):
        return (sample_output, "", 0)

    monkeypatch.setattr(AmassAdapter, "_run_subprocess", fake)
    findings = asyncio.run(orchestrator.run_module("amass", "acme.com", actor="agent"))
    by_target = {f.target: f.in_scope for f in findings}
    assert by_target["shop.acme.com"] is True
    assert by_target["evil-external.com"] is False


def test_audit_log_records_the_denied_tier_attempt(orchestrator):
    with pytest.raises(TierDenied):
        asyncio.run(
            orchestrator.run_module(
                "metasploit", "shop.acme.com", actor="agent", resource_script="/tmp/fake.rc"
            )
        )
    records = orchestrator.audit.read_all()
    assert any(r["allowed"] is False and r["actor"] == "agent" for r in records)


def test_touches_target_false_adapter_skips_scope_check_but_not_stage_check(orchestrator, monkeypatch):
    # searchsploit's "target" is a search term, not a host — scope_gate's
    # WHERE check (is_in_scope) must NOT apply, since "Apache 2.4.49"
    # will never match a domain/CIDR pattern and would wrongly deny this
    # otherwise. WHAT KIND (stage) still applies: searchsploit is a
    # "detect" stage adapter, which this scope's allowed_stages includes.
    from core.adapters.enrichment.searchsploit import SearchsploitAdapter

    async def fake(*a, **k):
        return ('{"RESULTS_EXPLOIT": []}', "", 0)

    monkeypatch.setattr(SearchsploitAdapter, "_run_subprocess", fake)
    findings = asyncio.run(orchestrator.run_module("searchsploit", "Apache 2.4.49", actor="agent"))
    assert len(findings) == 1
    assert findings[0].in_scope is True  # always True for touches_target=False


def test_touches_target_false_adapter_still_blocked_outside_engagement_window():
    from core.adapters.enrichment.searchsploit import SearchsploitAdapter

    expired_scope = make_scope(
        valid_from=datetime.now(timezone.utc) - timedelta(days=30),
        valid_until=datetime.now(timezone.utc) - timedelta(days=1),
    )
    tmp = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
    orch = Orchestrator(scope=expired_scope, audit=AuditLogger(tmp))

    with pytest.raises(ScopeDenied):
        asyncio.run(orch.run_module("searchsploit", "Apache 2.4.49", actor="agent"))


def test_in_scope_only_filters_correctly(orchestrator, monkeypatch):
    from core.adapters.sites.amass import AmassAdapter

    sample_output = "shop.acme.com\nevil-external.com\n"

    async def fake(*a, **k):
        return (sample_output, "", 0)

    monkeypatch.setattr(AmassAdapter, "_run_subprocess", fake)
    findings = asyncio.run(orchestrator.run_module("amass", "acme.com", actor="agent"))
    kept = Orchestrator.in_scope_only(findings)
    assert {f.target for f in kept} == {"shop.acme.com"}
