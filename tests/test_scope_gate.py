"""
Run with: pytest tests/test_scope_gate.py
Requires the real dependencies from requirements.txt to be installed —
these tests use actual Pydantic, not a stand-in.
"""
from datetime import datetime, timedelta, timezone

import pytest

from core.schemas.finding import Finding, Layer, Stage, Severity
from core.schemas.scope import ScopeFile, ScopeTargets
from core.scope_gate import authorize, is_in_scope, check_stage_allowed, ScopeDenied


@pytest.fixture
def scope():
    now = datetime.now(timezone.utc)
    return ScopeFile(
        engagement_id="client-acme-2026Q4",
        authorized_by="Jane Doe, CISO",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(days=14),
        targets=ScopeTargets(
            domains=["*.acme.com"],
            ip_ranges=["203.0.113.0/24"],
            excluded=["payroll.acme.com", "203.0.113.128/25"],
        ),
        allowed_stages=["recon", "detect", "verify"],
    )


def test_in_scope_domain(scope):
    assert is_in_scope("shop.acme.com", scope) is True


def test_exclusion_wins_over_wildcard(scope):
    assert is_in_scope("payroll.acme.com", scope) is False


def test_unrelated_domain_rejected(scope):
    assert is_in_scope("evil.com", scope) is False


def test_cidr_inclusion(scope):
    assert is_in_scope("203.0.113.55", scope) is True


def test_cidr_exclusion_sub_range(scope):
    assert is_in_scope("203.0.113.200", scope) is False


def test_exploit_stage_not_allowed_by_default(scope):
    assert check_stage_allowed(Stage.EXPLOIT, scope) is False


def test_authorize_blocks_exploit(scope):
    with pytest.raises(ScopeDenied):
        authorize("shop.acme.com", Stage.EXPLOIT, scope)


def test_authorize_blocks_out_of_scope(scope):
    with pytest.raises(ScopeDenied):
        authorize("evil.com", Stage.DETECT, scope)


def test_authorize_blocks_expired_engagement():
    now = datetime.now(timezone.utc)
    expired = ScopeFile(
        engagement_id="expired-test",
        authorized_by="Jane Doe",
        valid_from=now - timedelta(days=30),
        valid_until=now - timedelta(days=1),
        targets=ScopeTargets(domains=["*.acme.com"]),
    )
    with pytest.raises(ScopeDenied):
        authorize("shop.acme.com", Stage.DETECT, expired)


def test_scope_file_rejects_bad_window():
    now = datetime.now(timezone.utc)
    with pytest.raises(Exception):
        ScopeFile(
            engagement_id="bad-window",
            authorized_by="x",
            valid_from=now,
            valid_until=now - timedelta(days=1),  # before valid_from — must fail
            targets=ScopeTargets(domains=["*.acme.com"]),
        )


def test_mitm_requires_segment():
    now = datetime.now(timezone.utc)
    with pytest.raises(Exception):
        ScopeFile(
            engagement_id="bad-mitm",
            authorized_by="x",
            valid_from=now,
            valid_until=now + timedelta(days=1),
            targets=ScopeTargets(domains=["*.acme.com"]),
            allows_mitm=True,
            mitm_segment=None,  # must fail — allows_mitm requires a named segment
        )


def test_finding_requires_nonempty_target():
    with pytest.raises(Exception):
        Finding(
            engagement_id="client-acme-2026Q4",
            source_module="nmap",
            layer=Layer.DEVICES,
            stage=Stage.DETECT,
            target="   ",
            in_scope=True,
            severity=Severity.HIGH,
            title="x",
        )
