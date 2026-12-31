"""Run with: pytest tests/test_adapters_batch4.py

Note on BloodHound tests: like ZAP, bloodhound-python writes multiple
JSON files to a directory rather than stdout. The seam mocked for an
end-to-end run() test is therefore _collect() (subprocess + file read
together), not _run_subprocess() alone — same reasoning as ZAP's tests.
"""
import asyncio

import core.adapters.full_imports  # noqa: F401

from core.registry import get_adapter, Tier
from core.schemas.finding import Stage, Layer

from core.adapters.devices.netexec_enum import NetexecEnumAdapter, parse_netexec_shares
from core.adapters.devices.netexec_exploit import NetexecExploitAdapter
from core.adapters.devices.bloodhound_adapter import BloodhoundAdapter, parse_bloodhound_json_files

SAMPLE_NXC_SHARES = """
SMB  10.0.0.5  445  DC01   [*] Windows 10 / Server 2019 (name:DC01) (domain:acme.local)
SMB  10.0.0.5  445  DC01   [+] acme.local\\guest:
SMB  10.0.0.5  445  DC01   Share           Permissions     Remark
SMB  10.0.0.5  445  DC01   -----           -----------     ------
SMB  10.0.0.5  445  DC01   ADMIN$                          Remote Admin
SMB  10.0.0.5  445  DC01   NETLOGON        READ            Logon server share
SMB  10.0.0.5  445  DC01   SYSVOL          READ            Logon server share
"""

SAMPLE_BLOODHOUND_USERS_JSON = '{"data": [], "meta": {"type": "users", "count": 42}}'
SAMPLE_BLOODHOUND_COMPUTERS_JSON = '{"data": [], "meta": {"type": "computers", "count": 10}}'


# ---- registration / tiering ----

def test_netexec_enum_tier1_detect():
    r = get_adapter("netexec_enum")
    assert r.tier == Tier.EXECUTION and r.meta.stage == Stage.DETECT and r.meta.layer == Layer.DEVICES


def test_netexec_exploit_tier2():
    r = get_adapter("netexec_exploit")
    assert r.tier == Tier.EXPLOIT and r.meta.stage == Stage.EXPLOIT


def test_bloodhound_tier1_recon():
    r = get_adapter("bloodhound")
    assert r.tier == Tier.EXECUTION and r.meta.stage == Stage.RECON and r.meta.layer == Layer.DEVICES


# ---- pure parsing functions ----

def test_parse_netexec_shares():
    shares = parse_netexec_shares(SAMPLE_NXC_SHARES)
    names = {s["name"] for s in shares}
    assert names == {"ADMIN$", "NETLOGON", "SYSVOL"}


def test_parse_bloodhound_json_files():
    summary = parse_bloodhound_json_files(
        {
            "acme.local_users.json": SAMPLE_BLOODHOUND_USERS_JSON,
            "acme.local_computers.json": SAMPLE_BLOODHOUND_COMPUTERS_JSON,
        }
    )
    assert summary == {"users": 42, "computers": 10}


def test_parse_bloodhound_json_files_skips_garbage():
    summary = parse_bloodhound_json_files({"broken.json": "not json"})
    assert summary == {}


# ---- end-to-end run(), subprocess/file-read mocked ----

def test_netexec_enum_run_mocked(monkeypatch):
    adapter = NetexecEnumAdapter()

    async def fake(*a, **k):
        return (SAMPLE_NXC_SHARES, "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(adapter.run("10.0.0.5", "eng-1"))
    assert len(findings) == 3


def test_netexec_exploit_requires_credential():
    import pytest

    adapter = NetexecExploitAdapter()
    with pytest.raises(ValueError):
        asyncio.run(adapter.run("10.0.0.5", "eng-1", username="admin"))  # no password or hash


def test_netexec_exploit_accepts_hash(monkeypatch):
    adapter = NetexecExploitAdapter()

    async def fake(*a, **k):
        return ("Pwn3d!", "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(
        adapter.run("10.0.0.5", "eng-1", username="admin", ntlm_hash="aad3b435b51404ee:deadbeef")
    )
    assert findings[0].severity == "critical"


def test_bloodhound_run_mocked(monkeypatch):
    adapter = BloodhoundAdapter()

    async def fake_collect(target, username, password, domain):
        return {
            "acme.local_users.json": SAMPLE_BLOODHOUND_USERS_JSON,
            "acme.local_computers.json": SAMPLE_BLOODHOUND_COMPUTERS_JSON,
        }

    monkeypatch.setattr(adapter, "_collect", fake_collect)
    findings = asyncio.run(
        adapter.run("10.0.0.5", "eng-1", username="svc", password="pw", domain="acme.local")
    )
    assert len(findings) == 2
    titles = " ".join(f.title for f in findings)
    assert "42 users" in titles
    assert "10 computers" in titles


def test_bloodhound_requires_credentials():
    import pytest

    adapter = BloodhoundAdapter()
    with pytest.raises(ValueError):
        asyncio.run(adapter.run("10.0.0.5", "eng-1"))
