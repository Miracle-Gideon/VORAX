"""Run with: pytest tests/test_adapters_sites.py"""
import asyncio

import core.adapters.full_imports  # noqa: F401

from core.registry import get_adapter, Tier
from core.schemas.finding import Stage, Layer
from core.adapters.sites.amass import AmassAdapter, parse_amass_output
from core.adapters.sites.nuclei import NucleiAdapter, parse_nuclei_jsonl

SAMPLE_AMASS_OUTPUT = """
shop.acme.com
api.acme.com
shop.acme.com
dev.acme.com

"""

SAMPLE_NUCLEI_JSONL = "\n".join(
    [
        '{"template-id": "exposed-panel", "info": {"name": "Exposed Admin Panel", '
        '"severity": "medium", "description": "An admin panel is exposed.", '
        '"classification": {}}, "matched-at": "https://shop.acme.com/admin"}',
        '{"template-id": "CVE-2023-12345", "info": {"name": "Example Vuln", '
        '"severity": "critical", "description": "desc", '
        '"classification": {"cve-id": ["CVE-2023-12345"]}}, '
        '"matched-at": "https://shop.acme.com/"}',
    ]
)


# ---- registration / tiering ----

def test_amass_registered_tier1_recon():
    reg = get_adapter("amass")
    assert reg.tier == Tier.EXECUTION
    assert reg.meta.stage == Stage.RECON
    assert reg.meta.layer == Layer.SITES


def test_nuclei_registered_tier1_detect():
    reg = get_adapter("nuclei")
    assert reg.tier == Tier.EXECUTION
    assert reg.meta.stage == Stage.DETECT
    assert reg.meta.layer == Layer.SITES


# ---- pure parsing functions ----

def test_amass_parsing_dedupes_and_sorts():
    assert parse_amass_output(SAMPLE_AMASS_OUTPUT) == [
        "api.acme.com",
        "dev.acme.com",
        "shop.acme.com",
    ]


def test_nuclei_parsing_extracts_severity_and_cve():
    matches = parse_nuclei_jsonl(SAMPLE_NUCLEI_JSONL)
    assert len(matches) == 2
    assert matches[0]["info"]["severity"] == "medium"
    assert matches[1]["info"]["classification"]["cve-id"] == ["CVE-2023-12345"]


def test_nuclei_parsing_skips_garbage_lines():
    mixed = "not json at all\n" + SAMPLE_NUCLEI_JSONL
    matches = parse_nuclei_jsonl(mixed)
    assert len(matches) == 2  # garbage line skipped, not crashed


# ---- end-to-end run(), subprocess mocked (no real binary needed) ----

def test_amass_run_marks_discovered_targets_as_not_yet_scope_checked(monkeypatch):
    adapter = AmassAdapter()

    async def fake_subprocess(*args, **kwargs):
        return (SAMPLE_AMASS_OUTPUT, "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake_subprocess)

    findings = asyncio.run(adapter.run("acme.com", "eng-1"))
    assert len(findings) == 3
    assert all(f.in_scope is False for f in findings), (
        "discovered subdomains are NEW targets the orchestrator hasn't "
        "scope-checked yet — an adapter must never claim they're in scope"
    )


def test_nuclei_run_in_scope_true_for_the_given_target(monkeypatch):
    adapter = NucleiAdapter()

    async def fake_subprocess(*args, **kwargs):
        return (SAMPLE_NUCLEI_JSONL, "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake_subprocess)

    findings = asyncio.run(adapter.run("https://shop.acme.com", "eng-1"))
    assert len(findings) == 2
    assert all(f.in_scope is True for f in findings), (
        "nuclei evaluates the single given target — it doesn't discover "
        "new ones, so in_scope correctly carries over"
    )
    assert findings[1].cve == "CVE-2023-12345"
