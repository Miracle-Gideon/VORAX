"""Run with: pytest tests/test_adapters_batch2.py"""
import asyncio

import core.adapters.full_imports  # noqa: F401

from core.registry import get_adapter, Tier
from core.schemas.finding import Stage, Layer
from core.adapters.devices.shodan_adapter import ShodanAdapter, parse_shodan_host
from core.adapters.sites.httpx_adapter import HttpxAdapter, parse_httpx_jsonl
from core.adapters.sites.testssl import TestsslAdapter, parse_testssl_json

SAMPLE_SHODAN_RESPONSE = {
    "ip_str": "203.0.113.55",
    "data": [
        {"port": 443, "transport": "tcp", "product": "nginx", "version": "1.18.0", "cpe": ["cpe:/a:nginx:nginx:1.18.0"]},
        {"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.2p1", "cpe": []},
    ],
}

SAMPLE_HTTPX_JSONL = "\n".join(
    [
        '{"url": "https://shop.acme.com", "status_code": 200, "title": "Acme Shop", '
        '"webserver": "nginx", "tech": ["Nginx", "React"]}',
    ]
)

SAMPLE_TESTSSL_JSON = """
[
  {"id": "cert_expired", "ip": "203.0.113.55", "port": "443", "severity": "OK", "finding": "certificate valid"},
  {"id": "protocol_TLS1", "ip": "203.0.113.55", "port": "443", "severity": "MEDIUM", "finding": "TLS 1.0 offered"},
  {"id": "ROBOT", "ip": "203.0.113.55", "port": "443", "severity": "HIGH", "finding": "vulnerable to ROBOT", "cve": "CVE-2017-13099"}
]
"""


# ---- registration / tiering ----

def test_shodan_registered_tier1_recon():
    reg = get_adapter("shodan")
    assert reg.tier == Tier.EXECUTION
    assert reg.meta.stage == Stage.RECON
    assert reg.meta.layer == Layer.DEVICES
    assert reg.meta.binary is None  # API-based, no CLI binary


def test_httpx_registered_tier1_recon():
    reg = get_adapter("httpx")
    assert reg.tier == Tier.EXECUTION
    assert reg.meta.stage == Stage.RECON
    assert reg.meta.layer == Layer.SITES


def test_testssl_registered_tier1_detect():
    reg = get_adapter("testssl")
    assert reg.tier == Tier.EXECUTION
    assert reg.meta.stage == Stage.DETECT
    assert reg.meta.layer == Layer.SITES


# ---- pure parsing functions ----

def test_parse_shodan_host_extracts_services():
    records = parse_shodan_host(SAMPLE_SHODAN_RESPONSE)
    assert len(records) == 2
    assert records[0]["port"] == 443
    assert records[0]["product"] == "nginx"


def test_parse_httpx_jsonl():
    records = parse_httpx_jsonl(SAMPLE_HTTPX_JSONL)
    assert len(records) == 1
    assert records[0]["status_code"] == 200
    assert "React" in records[0]["tech"]


def test_parse_testssl_json_extracts_severity_and_cve():
    entries = parse_testssl_json(SAMPLE_TESTSSL_JSON)
    assert len(entries) == 3
    assert entries[1]["severity"] == "MEDIUM"
    assert entries[2]["cve"] == "CVE-2017-13099"


def test_parse_testssl_json_handles_garbage():
    assert parse_testssl_json("not json") == []


# ---- end-to-end run(), network/subprocess mocked ----

def test_shodan_run_requires_api_key():
    import pytest

    adapter = ShodanAdapter()
    with pytest.raises(ValueError):
        asyncio.run(adapter.run("203.0.113.55", "eng-1"))


def test_shodan_run_with_mocked_http(monkeypatch):
    adapter = ShodanAdapter()

    async def fake_to_thread(fn, *a, **k):
        return SAMPLE_SHODAN_RESPONSE

    monkeypatch.setattr("asyncio.to_thread", fake_to_thread)
    findings = asyncio.run(adapter.run("203.0.113.55", "eng-1", api_key="fake-key"))
    assert len(findings) == 2
    assert all(f.in_scope is True for f in findings)


def test_httpx_run_mocked(monkeypatch):
    adapter = HttpxAdapter()

    async def fake(*a, **k):
        return (SAMPLE_HTTPX_JSONL, "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(adapter.run("shop.acme.com", "eng-1"))
    assert len(findings) == 1
    assert "React" in findings[0].description


def test_testssl_run_mocked(monkeypatch):
    adapter = TestsslAdapter()

    async def fake(*a, **k):
        return (SAMPLE_TESTSSL_JSON, "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(adapter.run("shop.acme.com", "eng-1"))
    assert len(findings) == 3
    assert findings[2].cve == "CVE-2017-13099"
    assert findings[2].severity == "high"
