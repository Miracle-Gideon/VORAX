"""
VORAX Adapter base interface.

Every tool wrapper (Nmap, Nuclei, Metasploit, etc.) implements this
contract. An adapter's job is deliberately narrow: given a target the
CALLER has already cleared through scope_gate, run the underlying
tool and return normalized Findings. An adapter never checks scope
itself — that enforcement happens once, in the orchestrator, instead
of being re-implemented (and possibly gotten wrong) in every adapter.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass

from core.schemas.finding import Finding, Layer, Stage


@dataclass(frozen=True)
class AdapterMeta:
    """Static metadata about an adapter — used by the registry for
    routing/tiering and by the agent-safe import manifest for filtering."""

    name: str                   # unique key, e.g. "nmap", "sqlmap_verify"
    layer: Layer
    stage: Stage
    binary: str | None = None   # the CLI binary this adapter shells out to, if any
    free_tier: bool = True
    description: str = ""
    touches_target: bool = True  # False for purely local/offline lookups (e.g. searchsploit)
    # that don't act against any network target — see Orchestrator.run_module()


class BaseAdapter(ABC):
    meta: AdapterMeta

    @abstractmethod
    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        """Execute the underlying tool against `target`, return normalized
        Findings. Caller guarantees `target` already passed
        scope_gate.authorize() for this adapter's stage — this method
        does not and must not re-check scope itself."""
        raise NotImplementedError

    async def _run_subprocess(
        self, *args: str, timeout: int = 300, cwd: str | None = None
    ) -> tuple[str, str, int]:
        """Shared helper: run a CLI tool asynchronously and capture its
        output. Adapters that wrap a binary should go through this
        rather than calling subprocess directly, so timeout handling
        and decoding behavior stay consistent across every adapter.
        cwd is for tools (e.g. bloodhound-python) that write their
        output as files into the working directory rather than stdout."""
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            raise TimeoutError(f"{args[0]} timed out after {timeout}s")
        return (
            stdout.decode(errors="replace"),
            stderr.decode(errors="replace"),
            proc.returncode,
        )
