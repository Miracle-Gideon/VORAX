"""Run with: pytest tests/test_correlation.py"""
from core.correlation import normalize_target, correlate
from core.schemas.finding import Finding, Layer, Stage, Severity


def f(target, severity=Severity.INFO, source="nmap", in_scope=True, **kw):
    return Finding(
        engagement_id="eng-1",
        source_module=source,
        layer=Layer.SITES,
        stage=Stage.DETECT,
        target=target,
        in_scope=in_scope,
        severity=severity,
        title=kw.pop("title", "x"),
        **kw,
    )


# ---- normalize_target ----

def test_strips_scheme_and_path():
    assert normalize_target("https://shop.acme.com/admin") == "shop.acme.com"


def test_bare_hostname_unchanged():
    assert normalize_target("shop.acme.com") == "shop.acme.com"


def test_strips_port_from_hostname():
    assert normalize_target("shop.acme.com:8443") == "shop.acme.com"


def test_strips_port_from_ipv4():
    assert normalize_target("203.0.113.55:443") == "203.0.113.55"


def test_bracketed_ipv6_with_port():
    assert normalize_target("https://[2001:db8::1]:8080/path") == "2001:db8::1"


def test_bare_ipv6_left_as_is():
    # ambiguous to split without brackets — documented limitation, not a crash
    assert normalize_target("2001:db8::1") == "2001:db8::1"


# ---- correlate() ----

def test_merges_same_asset_across_different_adapters():
    findings = [
        f("shop.acme.com", source="amass"),
        f("https://shop.acme.com/admin", source="nuclei", severity=Severity.MEDIUM),
    ]
    result = correlate(findings)
    assert len(result.assets) == 1
    asset = result.assets[0]
    assert asset.canonical_target == "shop.acme.com"
    assert asset.sources == {"amass", "nuclei"}
    assert asset.raw_targets == {"shop.acme.com", "https://shop.acme.com/admin"}


def test_out_of_scope_findings_kept_separate_not_dropped():
    findings = [
        f("shop.acme.com", in_scope=True),
        f("evil-external.com", in_scope=False),
    ]
    result = correlate(findings)
    assert len(result.assets) == 1
    assert len(result.out_of_scope_findings) == 1
    assert result.out_of_scope_findings[0].target == "evil-external.com"


def test_assets_sorted_highest_severity_first():
    findings = [
        f("a.acme.com", severity=Severity.LOW),
        f("b.acme.com", severity=Severity.CRITICAL),
        f("c.acme.com", severity=Severity.MEDIUM),
    ]
    result = correlate(findings)
    order = [a.canonical_target for a in result.assets]
    assert order == ["b.acme.com", "c.acme.com", "a.acme.com"]


def test_highest_severity_picks_the_max_within_an_asset():
    findings = [
        f("shop.acme.com", severity=Severity.LOW, source="amass"),
        f("shop.acme.com", severity=Severity.CRITICAL, source="nuclei"),
    ]
    result = correlate(findings)
    assert result.assets[0].highest_severity == "critical"
