"""
NetexecEnumAdapter — Detect stage, Devices layer. Tier 1.

Read-only SMB enumeration (shares, password policy) via NetExec — the
actively maintained successor to CrackMapExec, which its own owner
archived in December 2023. Enumeration reads what the given account
(or an anonymous/null session, if the target allows one) can already
see — it doesn't attempt to authenticate as anyone it isn't already
authorized to be, which is the line that keeps this Tier 1.

Anything that ATTEMPTS credentials against accounts — password
spraying, pass-the-hash — is a fundamentally different action and
lives in netexec_exploit.py instead, Tier 2, in its own separate file
(see sqlmap_verify.py's docstring for why that file split matters).
"""

from __future__ import annotations

import re

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

# Every line nxc prints is prefixed with "SMB <ip> <port> <hostname>  "
# before the actual content — strip that off before looking at payload.
_PREFIX_RE = re.compile(r"^SMB\s+\S+\s+\d+\s+\S+\s+(.*)$")
_HEADER_RE = re.compile(r"^Share\s+Permissions\s+Remark", re.IGNORECASE)
_SEP_RE = re.compile(r"^-{2,}\s+-{2,}\s+-{2,}")


def parse_netexec_shares(stdout: str) -> list[dict]:
    """Simplified parser for nxc's `--shares` table output. Real nxc
    output formatting varies a bit by version, and this doesn't try to
    perfectly disambiguate an empty "permissions" column from the
    "remark" column when the row has only two payload fields — it's
    good enough to reliably extract share NAMES, same honesty level as
    the sqlmap text parser."""
    shares = []
    in_table = False
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        m = _PREFIX_RE.match(line)
        payload = m.group(1).strip() if m else line

        if _HEADER_RE.match(payload):
            in_table = True
            continue
        if _SEP_RE.match(payload):
            continue
        if in_table and payload:
            parts = re.split(r"\s{2,}", payload)
            if parts and parts[0]:
                shares.append(
                    {
                        "name": parts[0],
                        "permissions": parts[1] if len(parts) > 1 else "",
                        "remark": parts[2] if len(parts) > 2 else "",
                    }
                )
            else:
                in_table = False
    return shares


@register_adapter
class NetexecEnumAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="netexec_enum",
        layer=Layer.DEVICES,
        stage=Stage.DETECT,
        binary="nxc",
        free_tier=True,
        description="Read-only SMB share enumeration (nxc smb <target> --shares).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        args = ["nxc", "smb", target, "--shares"]
        username = options.get("username")
        if username is not None:
            args += ["-u", username, "-p", options.get("password", "")]

        stdout, stderr, code = await self._run_subprocess(*args, timeout=120)
        shares = parse_netexec_shares(stdout)

        if not shares:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="netexec_enum",
                    layer=Layer.DEVICES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="No SMB shares enumerated (access denied, or none exposed)",
                    description=(stderr or "").strip()[:500],
                )
            ]

        return [
            Finding(
                engagement_id=engagement_id,
                source_module="netexec_enum",
                layer=Layer.DEVICES,
                stage=Stage.DETECT,
                target=target,
                in_scope=True,
                severity=Severity.INFO,
                title=f"SMB share: {s['name']}",
                description=f"permissions={s['permissions']} remark={s['remark']}",
                evidence="nxc smb --shares",
            )
            for s in shares
        ]
