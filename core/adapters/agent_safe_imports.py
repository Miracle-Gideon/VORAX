"""
The ONLY adapter-import manifest the AI-agent process is allowed to
use. agent/main.py imports this module, and nothing else, at startup.

Tier 2 (exploit) adapter modules are deliberately never imported here,
so their classes never execute their @register_adapter decorator in
this process, so there is simply no reference to them anywhere in this
process's memory — not a permission check the agent could be talked
around, an import graph that does not contain them.

Rule for future adapters:
  - Tier 0/1 (recon, detect, verify) → import it here.
  - Tier 2 (exploit)                 → NEVER import it here.
                                        Add it to full_imports.py only.
"""

from core.adapters.devices.nmap import NmapAdapter  # noqa: F401
from core.adapters.devices.shodan_adapter import ShodanAdapter  # noqa: F401
from core.adapters.sites.amass import AmassAdapter  # noqa: F401
from core.adapters.sites.nuclei import NucleiAdapter  # noqa: F401
from core.adapters.sites.httpx_adapter import HttpxAdapter  # noqa: F401
from core.adapters.sites.testssl import TestsslAdapter  # noqa: F401
from core.adapters.enrichment.searchsploit import SearchsploitAdapter  # noqa: F401

# Future Tier 0/1 adapters (ZAP, NetExec enum-only mode, etc.) get
# their imports added here as they're built in later phases.
