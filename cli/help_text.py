"""
Help text: `help` alone lists command categories, `help <command>` or
`help <module>` gives that one thing's detail — a lookup, never a bulk
dump of everything at once.
"""

from __future__ import annotations

from core.enum_utils import enum_value
from core.registry import get_adapter

COMMAND_HELP = {
    "help": "help [command|module] — this list, or detail on one command/adapter.",
    "modules": "modules — list all registered adapters, with layer/stage/tier.",
    "run": "run <module> <target> [key=value ...] — execute an adapter against a target.",
    "scope": "scope load <path> — load an authorization scope file (JSON).",
    "findings": "findings — show everything gathered this session, as a table.",
    "correlate": "correlate — show findings merged into correlated assets.",
    "report": "report <client name> — generate an HTML report from this session's findings.",
    "clear": "clear — clear the screen.",
    "exit": "exit — leave VORAX (also: quit).",
}


def help_text(topic: str | None) -> str:
    if topic is None:
        width = max(len(c) for c in COMMAND_HELP)
        return "\n".join(f"{cmd.ljust(width)}  {desc}" for cmd, desc in COMMAND_HELP.items())

    if topic in COMMAND_HELP:
        return COMMAND_HELP[topic]

    try:
        reg = get_adapter(topic)
    except KeyError:
        return f"No help found for '{topic}'. Try `help` for commands, or `modules` for adapter names."

    binary = reg.meta.binary or "(API/library-based — no CLI binary)"
    return (
        f"{reg.meta.name} — {reg.meta.description}\n"
        f"  layer={enum_value(reg.meta.layer)}  stage={enum_value(reg.meta.stage)}  "
        f"tier={reg.tier.value}\n"
        f"  binary={binary}"
    )
