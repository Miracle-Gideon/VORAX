"""
Run with: pytest tests/test_agent_isolation.py

This is the test that actually matters for the "architecturally
absent, not told not to" guarantee. It spawns two SEPARATE Python
interpreters — not just two function calls in this one pytest
process — because module state (and therefore the adapter registry)
is per-interpreter. Importing agent_safe_imports and full_imports in
the same process would make metasploit show up in both, which would
prove nothing. Two real processes prove the actual thing: an agent
process that only ever imports agent_safe_imports never has
metasploit in its registry at all, under any circumstances.
"""
import subprocess
import sys
import textwrap
from pathlib import Path

PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)

AGENT_PROBE = textwrap.dedent(
    """
    import sys
    sys.path.insert(0, {root!r})
    import core.adapters.agent_safe_imports
    from core.registry import all_adapter_names
    print(",".join(all_adapter_names()))
    """
)

FULL_PROBE = textwrap.dedent(
    """
    import sys
    sys.path.insert(0, {root!r})
    import core.adapters.full_imports
    from core.registry import all_adapter_names
    print(",".join(all_adapter_names()))
    """
)


def _run_probe(template: str) -> set[str]:
    code = template.format(root=PROJECT_ROOT)
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"probe process failed:\n{result.stderr}"
    names = result.stdout.strip()
    return set(names.split(",")) if names else set()


def test_agent_process_never_sees_exploit_adapters():
    names = _run_probe(AGENT_PROBE)
    assert "nmap" in names
    assert "metasploit" not in names, (
        "metasploit is reachable from an agent-only import — "
        "the Tier 2 boundary is broken"
    )


def test_human_process_sees_everything():
    names = _run_probe(FULL_PROBE)
    assert "nmap" in names
    assert "metasploit" in names
