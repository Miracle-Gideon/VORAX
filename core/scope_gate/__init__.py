"""
VORAX scope-gate: the single deterministic checkpoint every module
invocation passes through before it ever touches a target.

This is plain, non-LLM code on purpose. The AI agent (and the human
shell) can REQUEST that a module run — this is what actually decides,
every single time, with no exceptions and no model judgment involved.
"""

from __future__ import annotations

from datetime import datetime, timezone
from fnmatch import fnmatch
from ipaddress import ip_address, ip_network

from core.schemas.finding import Stage
from core.schemas.scope import ScopeFile


class ScopeDenied(Exception):
    """Raised when an action is attempted outside the current authorization."""


def _domain_matches(target: str, pattern: str) -> bool:
    return fnmatch(target.lower(), pattern.lower())


def _ip_in_any_range(target: str, ranges: list[str]) -> bool:
    try:
        addr = ip_address(target)
    except ValueError:
        return False
    return any(addr in ip_network(r) for r in ranges)


def is_engagement_active(scope: ScopeFile, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return scope.valid_from <= now <= scope.valid_until


def is_in_scope(target: str, scope: ScopeFile) -> bool:
    """True only if target is explicitly included and not explicitly excluded.

    Exclusion always wins, regardless of how broad an inclusion pattern is —
    e.g. an engagement authorizing "*.acme.com" with "payroll.acme.com"
    excluded must still reject payroll.acme.com.
    """
    domain_excludes = [e for e in scope.targets.excluded if "/" not in e]
    cidr_excludes = [e for e in scope.targets.excluded if "/" in e]

    if any(_domain_matches(target, pat) for pat in domain_excludes):
        return False
    if _ip_in_any_range(target, cidr_excludes):
        return False

    domain_ok = any(_domain_matches(target, pat) for pat in scope.targets.domains)
    ip_ok = _ip_in_any_range(target, scope.targets.ip_ranges)
    return domain_ok or ip_ok


def check_stage_allowed(stage: Stage, scope: ScopeFile) -> bool:
    stage_value = stage.value if isinstance(stage, Stage) else stage
    return stage_value in scope.allowed_stages


def check_mitm_allowed(segment: str, scope: ScopeFile) -> bool:
    return scope.allows_mitm and scope.mitm_segment == segment


def authorize(
    target: str,
    stage: Stage,
    scope: ScopeFile,
    *,
    mitm_segment: str | None = None,
) -> None:
    """Raise ScopeDenied with a specific reason if the action isn't authorized.

    Call this before EVERY adapter invocation — human shell and agent
    process alike. There is no second, looser path.
    """
    if not is_engagement_active(scope):
        raise ScopeDenied(f"engagement {scope.engagement_id} is not currently active")

    if not is_in_scope(target, scope):
        raise ScopeDenied(f"target '{target}' is not within the authorized scope")

    if not check_stage_allowed(stage, scope):
        stage_value = stage.value if isinstance(stage, Stage) else stage
        raise ScopeDenied(f"stage '{stage_value}' is not authorized for this engagement")

    if mitm_segment is not None and not check_mitm_allowed(mitm_segment, scope):
        raise ScopeDenied(f"MITM on segment '{mitm_segment}' is not explicitly authorized")
