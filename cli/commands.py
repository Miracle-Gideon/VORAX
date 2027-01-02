"""
Command dispatch. Deliberately returns structured DATA (a CommandResult),
never a Rich renderable — that's cli/render.py's job. This is what
makes the actual command logic testable without Rich or prompt_toolkit
installed: the test only needs to check what handle_command() decided
to return, not whether it printed correctly.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from core.correlation import CorrelatedAsset, correlate
from core.registry import all_adapter_names
from core.schemas.finding import Finding
from core.scope_gate import ScopeDenied
from core.orchestrator import TierDenied
from cli.help_text import help_text
from cli.session import CliSession
from report.generator import build_report_context, render_report_html


@dataclass
class CommandResult:
    message: str | None = None
    findings: list[Finding] | None = None
    modules: list[str] | None = None
    assets: list[CorrelatedAsset] | None = None
    should_exit: bool = False
    should_clear: bool = False


def build_completer_tree() -> dict:
    """Plain dict — cli/completer.py wraps this with NestedCompleter/
    FuzzyCompleter. Kept as plain data here so it's testable without
    prompt_toolkit installed."""
    module_names = {name: None for name in all_adapter_names()}
    return {
        "help": {**module_names, **{cmd: None for cmd in ("modules", "run", "scope", "findings", "correlate", "report", "clear", "exit")}},
        "run": module_names,
        "scope": {"load": None},
        "modules": None,
        "findings": None,
        "correlate": None,
        "report": None,
        "clear": None,
        "exit": None,
        "quit": None,
    }


async def handle_command(session: CliSession, line: str) -> CommandResult:
    line = line.strip()
    if not line:
        return CommandResult()

    parts = line.split()
    cmd, args = parts[0], parts[1:]

    if cmd in ("exit", "quit"):
        return CommandResult(should_exit=True)

    if cmd == "clear":
        return CommandResult(should_clear=True)

    if cmd == "help":
        return CommandResult(message=help_text(args[0] if args else None))

    if cmd == "modules":
        return CommandResult(modules=sorted(all_adapter_names()))

    if cmd == "scope":
        if len(args) >= 2 and args[0] == "load":
            try:
                scope = session.load_scope(args[1])
            except FileNotFoundError:
                return CommandResult(message=f"No such file: {args[1]}")
            except Exception as e:  # malformed scope file — surface it, don't crash the shell
                return CommandResult(message=f"Could not load scope file: {e}")
            return CommandResult(message=f"Scope loaded: {scope.engagement_id} (authorized by {scope.authorized_by})")
        return CommandResult(message="Usage: scope load <path>")

    if cmd == "run":
        if len(args) < 2:
            return CommandResult(message="Usage: run <module> <target> [key=value ...]")
        if session.orchestrator is None:
            return CommandResult(message="No scope loaded — use `scope load <path>` first.")

        module_name, target, *kv_pairs = args
        options = dict(p.split("=", 1) for p in kv_pairs if "=" in p)

        try:
            findings = await session.orchestrator.run_module(
                module_name, target, actor="human", **options
            )
        except KeyError:
            return CommandResult(message=f"Unknown module: '{module_name}'. Try `modules`.")
        except ScopeDenied as e:
            return CommandResult(message=f"Denied by scope gate: {e}")
        except TierDenied as e:
            return CommandResult(message=f"Denied by tier check: {e}")
        except ValueError as e:
            return CommandResult(message=f"Error: {e}")

        session.findings.extend(findings)
        return CommandResult(findings=findings)

    if cmd == "findings":
        return CommandResult(findings=session.findings)

    if cmd == "correlate":
        result = correlate(session.findings)
        return CommandResult(assets=result.assets)

    if cmd == "report":
        if not args:
            return CommandResult(message="Usage: report <client name>")
        if session.scope is None:
            return CommandResult(message="No scope loaded — use `scope load <path>` first.")

        client_name = " ".join(args)
        tools_used = sorted({f.source_module for f in session.findings})
        ctx = build_report_context(
            session.scope, session.findings, client_name=client_name, tools_used=tools_used
        )
        html = render_report_html(ctx)
        out_path = f"report_{session.scope.engagement_id}.html"
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html)
        return CommandResult(message=f"Report written to {out_path}")

    return CommandResult(message=f"Unknown command: '{cmd}'. Try `help`.")
