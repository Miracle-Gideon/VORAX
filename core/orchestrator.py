"""
VORAX orchestrator — the single surface that actually executes
adapters on anyone's behalf: the human shell/GUI today, and (via IPC,
once the agent process exists) the AI agent too.

Two INDEPENDENT safety checks happen on every call here, not one:

  1. scope_gate.authorize() — is this target/stage authorized at all,
     for ANYONE, right now?
  2. the tier allow-list below — if the request says it came from the
     agent actor, is this even an adapter the agent is allowed to ask
     for?

Check #2 exists even though the agent process can't physically import
Tier 2 adapter classes (see core/adapters/agent_safe_imports.py vs
full_imports.py) — this orchestrator itself has full adapter access,
since it serves the human shell too, so it is the one place that
could be fooled by a manipulated agent request (e.g. attacker-
controlled content in a scan result tricking the model into emitting
a request naming an exploit adapter by name) unless it checks for
itself. So it does — deterministically, every call, regardless of
what the agent process's own import graph already prevents.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from core.audit import AuditLogger
from core.registry import get_adapter, list_adapters, Tier
from core.schemas.finding import Finding
from core.schemas.scope import ScopeFile
from core.scope_gate import authorize, is_in_scope, ScopeDenied


class TierDenied(Exception):
    """Raised when an actor requests an adapter outside what their tier allows."""


def agent_callable_names() -> set[str]:
    """Names the agent actor may request — Tier 1 (execution) adapters
    only. Recomputed from the live registry each call, since the
    registry's contents depend on which adapters happen to be
    imported in THIS process, not on a cached snapshot."""
    return {a.meta.name for a in list_adapters(tier=Tier.EXECUTION)}


@dataclass
class Orchestrator:
    scope: ScopeFile
    audit: AuditLogger

    async def run_module(
        self,
        adapter_name: str,
        target: str,
        *,
        actor: Literal["human", "agent"] = "human",
        mitm_segment: str | None = None,
        **options,
    ) -> list[Finding]:
        action = f"run_module:{adapter_name}"

        try:
            registered = get_adapter(adapter_name)
        except KeyError:
            self.audit.log_decision(
                engagement_id=self.scope.engagement_id,
                actor=actor,
                action=action,
                target=target,
                allowed=False,
                reason="unknown adapter",
            )
            raise

        if actor == "agent" and adapter_name not in agent_callable_names():
            self.audit.log_decision(
                engagement_id=self.scope.engagement_id,
                actor=actor,
                action=action,
                target=target,
                allowed=False,
                reason=f"adapter not in agent's tier allow-list (tier={registered.tier.value})",
            )
            raise TierDenied(
                f"the agent actor is not permitted to call '{adapter_name}' "
                f"(tier={registered.tier.value})"
            )

        try:
            authorize(target, registered.meta.stage, self.scope, mitm_segment=mitm_segment)
        except ScopeDenied as e:
            self.audit.log_decision(
                engagement_id=self.scope.engagement_id,
                actor=actor,
                action=action,
                target=target,
                allowed=False,
                reason=str(e),
            )
            raise

        self.audit.log_decision(
            engagement_id=self.scope.engagement_id,
            actor=actor,
            action=action,
            target=target,
            allowed=True,
            reason="",
        )

        adapter = registered.adapter_cls()
        findings = await adapter.run(target, self.scope.engagement_id, **options)

        # The orchestrator is the single source of truth for scope status.
        # Never trust what an adapter claims — recompute for every finding
        # returned. This is what makes Amass-discovered subdomains safe:
        # they come back in_scope=False from the adapter (see its
        # docstring), and are only ever promoted to True here, by actually
        # checking them against the scope file.
        for f in findings:
            f.in_scope = is_in_scope(f.target, self.scope)

        self.audit.log_module_run(
            engagement_id=self.scope.engagement_id,
            actor=actor,
            module=adapter_name,
            target=target,
            finding_ids=[f.id for f in findings],
        )
        return findings

    @staticmethod
    def in_scope_only(findings: list[Finding]) -> list[Finding]:
        """Convenience filter for callers chaining findings into a next
        stage — e.g. only feeding Amass's in-scope discoveries into Nuclei."""
        return [f for f in findings if f.in_scope]
