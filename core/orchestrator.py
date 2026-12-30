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
from core.scope_gate import authorize, is_in_scope, is_engagement_active, check_stage_allowed, ScopeDenied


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
            if registered.meta.touches_target:
                authorize(target, registered.meta.stage, self.scope, mitm_segment=mitm_segment)
            else:
                # Purely local/offline lookups (e.g. searchsploit) have no
                # real network target to validate — "target" here is just
                # a search term, not a host. Scope's WHERE dimension
                # doesn't apply, but WHEN (engagement window) and WHAT KIND
                # (stage) still do, so those two checks still run.
                if not is_engagement_active(self.scope):
                    raise ScopeDenied(f"engagement {self.scope.engagement_id} is not currently active")
                if not check_stage_allowed(registered.meta.stage, self.scope):
                    raise ScopeDenied(
                        f"stage '{registered.meta.stage.value}' is not authorized for this engagement"
                    )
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
        #
        # Exception: adapters with touches_target=False (e.g. searchsploit)
        # report on a search term, not a host — there is no scope concept
        # to violate, so they're always safe to include as-is.
        for f in findings:
            f.in_scope = True if not registered.meta.touches_target else is_in_scope(f.target, self.scope)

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
