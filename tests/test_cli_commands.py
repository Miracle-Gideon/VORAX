"""Run with: pytest tests/test_cli_commands.py

Deliberately imports nothing from Rich or prompt_toolkit — commands.py
doesn't depend on either, which is the entire point of splitting
command logic from display (see cli/commands.py's docstring).
"""
import asyncio
import json
import tempfile
from datetime import datetime, timedelta, timezone

import core.adapters.full_imports  # noqa: F401

from cli.commands import handle_command, build_completer_tree
from cli.help_text import help_text
from cli.session import CliSession


def write_sample_scope_file() -> str:
    now = datetime.now(timezone.utc)
    data = {
        "engagement_id": "client-acme-2026Q4",
        "authorized_by": "Jane Doe, CISO",
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=14)).isoformat(),
        "targets": {
            "domains": ["acme.com", "*.acme.com"],
            "ip_ranges": ["203.0.113.0/24"],
            "excluded": ["payroll.acme.com"],
        },
        "allowed_stages": ["recon", "detect", "verify"],
    }
    fd, path = tempfile.mkstemp(suffix=".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)
    return path


def run(coro):
    return asyncio.run(coro)


def test_empty_line_returns_empty_result():
    session = CliSession()
    result = run(handle_command(session, "   "))
    assert result.message is None and result.findings is None


def test_exit_and_quit():
    session = CliSession()
    assert run(handle_command(session, "exit")).should_exit is True
    assert run(handle_command(session, "quit")).should_exit is True


def test_clear():
    session = CliSession()
    assert run(handle_command(session, "clear")).should_clear is True


def test_help_no_args_lists_commands():
    session = CliSession()
    result = run(handle_command(session, "help"))
    assert "run" in result.message and "scope" in result.message


def test_help_specific_module():
    session = CliSession()
    result = run(handle_command(session, "help nmap"))
    assert "nmap" in result.message
    assert "tier=" in result.message


def test_help_unknown_topic():
    assert "No help found" in help_text("not-a-real-thing")


def test_modules_lists_registered_adapters():
    session = CliSession()
    result = run(handle_command(session, "modules"))
    assert "nmap" in result.modules
    assert "metasploit" in result.modules  # this test process has full_imports loaded


def test_run_without_scope_loaded():
    session = CliSession()
    result = run(handle_command(session, "run nmap shop.acme.com"))
    assert "No scope loaded" in result.message


def test_scope_load_success():
    session = CliSession()
    path = write_sample_scope_file()
    result = run(handle_command(session, f"scope load {path}"))
    assert "client-acme-2026Q4" in result.message
    assert session.scope is not None
    assert session.orchestrator is not None


def test_scope_load_missing_file():
    session = CliSession()
    result = run(handle_command(session, "scope load /no/such/file.json"))
    assert "No such file" in result.message


def test_run_unknown_module(monkeypatch):
    session = CliSession()
    path = write_sample_scope_file()
    run(handle_command(session, f"scope load {path}"))
    result = run(handle_command(session, "run not-a-real-module shop.acme.com"))
    assert "Unknown module" in result.message


def test_run_out_of_scope_target(monkeypatch):
    session = CliSession()
    path = write_sample_scope_file()
    run(handle_command(session, f"scope load {path}"))
    result = run(handle_command(session, "run nmap evil.com"))
    assert "Denied by scope gate" in result.message


def test_run_tier_denied_for_exploit_stage(monkeypatch):
    session = CliSession()
    path = write_sample_scope_file()
    run(handle_command(session, f"scope load {path}"))
    # metasploit's stage isn't in allowed_stages for this scope (no "exploit") —
    # this actually exercises the scope-gate path, not the tier path, since
    # actor="human" in the CLI. Confirms the CLI surfaces ScopeDenied cleanly.
    result = run(handle_command(session, "run metasploit shop.acme.com resource_script=/tmp/x.rc"))
    assert "Denied" in result.message


def test_run_success_accumulates_findings(monkeypatch):
    from core.adapters.devices.nmap import NmapAdapter

    async def fake(*a, **k):
        return ("", "", 0)

    monkeypatch.setattr(NmapAdapter, "_run_subprocess", fake)

    session = CliSession()
    path = write_sample_scope_file()
    run(handle_command(session, f"scope load {path}"))
    result = run(handle_command(session, "run nmap shop.acme.com"))
    assert result.findings is not None
    assert len(session.findings) == len(result.findings)


def test_findings_and_correlate(monkeypatch):
    from core.adapters.devices.nmap import NmapAdapter

    async def fake(*a, **k):
        return ("80/tcp open http Apache httpd 2.4.41", "", 0)

    monkeypatch.setattr(NmapAdapter, "_run_subprocess", fake)

    session = CliSession()
    path = write_sample_scope_file()
    run(handle_command(session, f"scope load {path}"))
    run(handle_command(session, "run nmap shop.acme.com"))

    findings_result = run(handle_command(session, "findings"))
    assert len(findings_result.findings) >= 1

    correlate_result = run(handle_command(session, "correlate"))
    assert len(correlate_result.assets) >= 1


def test_report_without_scope():
    session = CliSession()
    result = run(handle_command(session, "report Acme Corp"))
    assert "No scope loaded" in result.message


def test_report_generates_file(monkeypatch, tmp_path, ):
    import os

    from core.adapters.devices.nmap import NmapAdapter

    async def fake(*a, **k):
        return ("", "", 0)

    monkeypatch.setattr(NmapAdapter, "_run_subprocess", fake)

    old_cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        session = CliSession()
        path = write_sample_scope_file()
        run(handle_command(session, f"scope load {path}"))
        run(handle_command(session, "run nmap shop.acme.com"))
        result = run(handle_command(session, "report Acme Corp"))
        assert "Report written to" in result.message
        written_path = result.message.split("Report written to ")[1]
        assert os.path.exists(written_path)
    finally:
        os.chdir(old_cwd)


def test_unknown_command():
    session = CliSession()
    result = run(handle_command(session, "bogus"))
    assert "Unknown command" in result.message


def test_build_completer_tree_includes_modules_and_commands():
    tree = build_completer_tree()
    assert "nmap" in tree["run"]
    assert "load" in tree["scope"]
    assert "exit" in tree
