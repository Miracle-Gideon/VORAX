"""VORAX adapters — tool wrappers, organized by layer (sites/devices/networks/enrichment).

Do not import adapter modules directly from here. Use one of the two
manifests instead:
  - agent_safe_imports.py  — Tier 0/1 only. The agent process imports this.
  - full_imports.py        — everything, Tier 2 included. Human shell/orchestrator only.
"""
