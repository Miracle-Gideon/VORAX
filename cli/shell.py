"""
VORAX interactive shell. Thin on purpose: every real decision already
happened in commands.py (testable without this file's dependencies at
all). This file's only job is the prompt loop, completion, and
printing — import prompt_toolkit/Rich, run the REPL, done.
"""

from __future__ import annotations

import asyncio

from prompt_toolkit import PromptSession
from rich.console import Console

from cli.commands import handle_command
from cli.completer import build_completer
from cli.session import CliSession
from cli.render import render_result

BANNER = "VORAX\nEnter the unknown.\n\nType `help` to get started, `exit` to leave.\n"


async def main() -> None:
    console = Console()
    console.print(BANNER)

    session = CliSession()
    prompt = PromptSession(completer=build_completer(), complete_while_typing=True)

    while True:
        try:
            line = await prompt.prompt_async("vorax> ")
        except (EOFError, KeyboardInterrupt):
            break

        result = await handle_command(session, line)

        if result.should_clear:
            console.clear()
            continue

        render_result(result, console)

        if result.should_exit:
            break

    console.print("Goodbye.")


if __name__ == "__main__":
    asyncio.run(main())
