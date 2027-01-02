"""
Live dropdown autocomplete. Wraps commands.build_completer_tree()'s
plain dict (tested independently, no prompt_toolkit needed) with the
actual prompt_toolkit completer classes — this file is the one place
that import happens for completion.
"""

from __future__ import annotations

from prompt_toolkit.completion import NestedCompleter, FuzzyCompleter

from cli.commands import build_completer_tree


def build_completer() -> FuzzyCompleter:
    tree = build_completer_tree()
    return FuzzyCompleter(NestedCompleter.from_nested_dict(tree))
