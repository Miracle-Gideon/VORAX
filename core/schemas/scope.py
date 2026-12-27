"""
VORAX Core Schema: ScopeFile

The signed authorization record for one engagement. Nothing in VORAX
runs against a target without first being checked against an instance
of this model by core.scope_gate — see that module for the actual
enforcement logic. This file only defines the shape and does basic
structural validation (e.g. CIDRs must parse); it does not decide
whether any particular action is allowed.
"""

from __future__ import annotations

from datetime import datetime
from ipaddress import ip_network
from typing import Optional

from pydantic import BaseModel, Field, field_validator, model_validator


class ScopeTargets(BaseModel):
    domains: list[str] = Field(default_factory=list)       # may include wildcards: "*.acme.com"
    ip_ranges: list[str] = Field(default_factory=list)      # CIDR notation: "203.0.113.0/24"
    excluded: list[str] = Field(default_factory=list)       # domains or CIDRs — always wins over inclusion

    @field_validator("ip_ranges")
    @classmethod
    def validate_cidrs(cls, v: list[str]) -> list[str]:
        for cidr in v:
            ip_network(cidr)  # raises ValueError at load time if malformed, not mid-engagement
        return v

    @field_validator("excluded")
    @classmethod
    def validate_excluded_cidrs(cls, v: list[str]) -> list[str]:
        for entry in v:
            if "/" in entry:
                ip_network(entry)
        return v


class ScopeFile(BaseModel):
    engagement_id: str
    authorized_by: str
    valid_from: datetime
    valid_until: datetime
    targets: ScopeTargets
    allowed_stages: list[str] = Field(default_factory=lambda: ["recon", "detect", "verify"])
    exploit_requires_separate_signoff: bool = True
    allows_mitm: bool = False                # must be explicitly set — MITM has collateral blast radius
    mitm_segment: Optional[str] = None       # required if allows_mitm is True

    @model_validator(mode="after")
    def check_window_and_mitm(self) -> "ScopeFile":
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        if self.allows_mitm and not self.mitm_segment:
            raise ValueError("allows_mitm=True requires mitm_segment to be set")
        return self
