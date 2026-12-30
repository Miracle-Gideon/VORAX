"""Run with: pytest tests/test_adapters_enrichment.py"""
import asyncio

import core.adapters.full_imports  # noqa: F401

from core.registry import get_adapter, Tier
from core.schemas.finding import Stage, Layer
from core.adapters.enrichment.searchsploit import SearchsploitAdapter, parse_searchsploit_json

SAMPLE_SEARCHSPLOIT_JSON = """
{
  "SEARCH": "Apache 2.4.49",
  "RESULTS_EXPLOIT": [
    {"Title": "Apache 2.4.49 - Path Traversal & RCE", "EDB-ID": "50383",
     "Platform": "multiple", "Type": "webapps", "Path": "exploits/multiple/webapps/50383.sh"}
  ]
}
"""


def test_searchsploit_registered_tier1_detect_no_target_touch():
    reg = get_adapter("searchsploit")
    assert reg.tier == Tier.EXECUTION
    assert reg.meta.stage == Stage.DETECT
    assert reg.meta.layer == Layer.ENRICHMENT
    assert reg.meta.touches_target is False


def test_parse_searchsploit_json():
    results = parse_searchsploit_json(SAMPLE_SEARCHSPLOIT_JSON)
    assert len(results) == 1
    assert results[0]["EDB-ID"] == "50383"


def test_parse_searchsploit_handles_garbage():
    assert parse_searchsploit_json("not json") == []


def test_searchsploit_run_mocked(monkeypatch):
    adapter = SearchsploitAdapter()

    async def fake(*a, **k):
        return (SAMPLE_SEARCHSPLOIT_JSON, "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(adapter.run("Apache 2.4.49", "eng-1"))
    assert len(findings) == 1
    assert "Path Traversal" in findings[0].title
    assert "50383" in findings[0].evidence


def test_searchsploit_run_no_results(monkeypatch):
    adapter = SearchsploitAdapter()

    async def fake(*a, **k):
        return ('{"RESULTS_EXPLOIT": []}', "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(adapter.run("some-obscure-product 9.9.9", "eng-1"))
    assert len(findings) == 1
    assert "No known public exploit" in findings[0].title
