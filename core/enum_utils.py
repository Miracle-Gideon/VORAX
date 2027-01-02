"""
Shared helper for defensively normalizing an enum-or-plain-string value
to a plain string for display. Finding's use_enum_values=True config
SHOULD already store severity/stage/layer as plain strings rather than
enum members, but str() of an enum member can render as
"Severity.CRITICAL" instead of "critical" depending on exactly how a
value arrived somewhere (this bit the report module once — see its
generator.py — and would silently break CSS class matching / table
column values anywhere else this same pattern shows up, e.g. the CLI).

Centralized here rather than reimplemented per caller.
"""

from __future__ import annotations


def enum_value(x) -> str:
    return x.value if hasattr(x, "value") else str(x)
