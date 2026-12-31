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
from core.adapters.devices.netexec_enum import NetexecEnumAdapter  # noqa: F401
from core.adapters.devices.bloodhound_adapter import BloodhoundAdapter  # noqa: F401
from core.adapters.devices.greenbone import GreenboneAdapter  # noqa: F401
from core.adapters.sites.amass import AmassAdapter  # noqa: F401
from core.adapters.sites.nuclei import NucleiAdapter  # noqa: F401
from core.adapters.sites.httpx_adapter import HttpxAdapter  # noqa: F401
from core.adapters.sites.testssl import TestsslAdapter  # noqa: F401
from core.adapters.sites.zap import ZapBaselineAdapter, ZapFullAdapter  # noqa: F401
from core.adapters.sites.sqlmap_verify import SqlmapVerifyAdapter  # noqa: F401
from core.adapters.sites.commix_verify import CommixVerifyAdapter  # noqa: F401
from core.adapters.enrichment.searchsploit import SearchsploitAdapter  # noqa: F401

# IMPORTANT: sqlmap_exploit.py, commix_exploit.py, and
# netexec_exploit.py must NEVER be imported here, even transitively.
# Each exploit variant lives in its OWN file, separate from its verify/
# enum counterpart above, specifically so this file can import "just
# the safe one" without Python executing the exploit class's
# @register_adapter decorator as a side effect of loading a shared
# module. See sqlmap_verify.py's docstring — this is a real bug that
# happened once already in this project (sqlmap/commix), not a
# hypothetical.

# Future Tier 0/1 adapters (NetExec enum-only mode, BloodHound, etc.)
# get their imports added here as they're built in later phases.
