"""
Full adapter import manifest — used ONLY by the human-facing
orchestrator, CLI, and GUI entrypoints. Imports every adapter, Tier 2
(exploit) included.

NEVER import this module, or any Tier 2 adapter module directly, from
the agent process's entrypoint. If you're adding code to agent/, you
want core.adapters.agent_safe_imports instead.
"""

from core.adapters.agent_safe_imports import *  # noqa: F401,F403

from core.adapters.devices.metasploit import MetasploitAdapter  # noqa: F401
from core.adapters.sites.sqlmap_exploit import SqlmapExploitAdapter  # noqa: F401
from core.adapters.sites.commix_exploit import CommixExploitAdapter  # noqa: F401
from core.adapters.devices.netexec_exploit import NetexecExploitAdapter  # noqa: F401

# Future Tier 2 (exploit) adapters get imported here, and ONLY here.
