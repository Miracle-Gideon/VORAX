"""Run with: pytest tests/test_report_generator.py

PDF rendering (render_report_pdf) needs WeasyPrint's system libraries
(pango, cairo) and isn't exercised here beyond confirming the import
is lazy — see the module docstring in generator.py for why.
"""
from datetime import datetime, timedelta, timezone

from core.schemas.finding import Finding, Layer, Stage, Severity
from core.schemas.scope import ScopeFile, ScopeTargets
from report.generator import build_report_context, render_report_html


def make_scope():
    now = datetime.now(timezone.utc)
    return ScopeFile(
        engagement_id="client-acme-2026Q4",
        authorized_by="Jane Doe, CISO",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=13),
        targets=ScopeTargets(
            domains=["acme.com", "*.acme.com"],
            ip_ranges=["203.0.113.0/24"],
            excluded=["payroll.acme.com"],
        ),
        allowed_stages=["recon", "detect", "verify"],
    )


def f(target, severity, in_scope=True, title="x", evidence="", cve=None, source="nuclei"):
    return Finding(
        engagement_id="client-acme-2026Q4",
        source_module=source,
        layer=Layer.SITES,
        stage=Stage.DETECT,
        target=target,
        in_scope=in_scope,
        severity=severity,
        title=title,
        evidence=evidence,
        cve=cve,
    )


def test_build_report_context_counts_by_severity():
    findings = [
        f("shop.acme.com", Severity.CRITICAL, title="SQLi confirmed"),
        f("shop.acme.com", Severity.LOW, title="Missing security header"),
        f("evil-external.com", Severity.HIGH, in_scope=False, title="out of scope thing"),
    ]
    ctx = build_report_context(
        make_scope(), findings, client_name="Acme Corp", tools_used=["nuclei", "nmap"]
    )
    assert ctx.severity_counts["critical"] == 1
    assert ctx.severity_counts["low"] == 1
    assert ctx.severity_counts["high"] == 0  # the high one was out of scope, correctly excluded
    assert len(ctx.out_of_scope_findings) == 1


def test_build_report_context_top_findings_sorted_by_severity():
    findings = [
        f("a.acme.com", Severity.LOW, title="low thing"),
        f("b.acme.com", Severity.CRITICAL, title="critical thing"),
        f("c.acme.com", Severity.MEDIUM, title="medium thing"),
    ]
    ctx = build_report_context(make_scope(), findings, client_name="Acme Corp", tools_used=["nuclei"])
    assert ctx.top_findings[0].title == "critical thing"
    assert ctx.top_findings[-1].title == "low thing"


def test_build_report_context_scrubs_secrets():
    findings = [
        f(
            "shop.acme.com",
            Severity.HIGH,
            title="Leaked key AKIAABCDEFGHIJKLMNOP",
            evidence="AKIAABCDEFGHIJKLMNOP",
        )
    ]
    ctx = build_report_context(make_scope(), findings, client_name="Acme Corp", tools_used=["nuclei"])
    all_evidence = " ".join(a.findings[0].evidence for a in ctx.assets)
    assert "AKIAABCDEFGHIJKLMNOP" not in all_evidence
    assert "[REDACTED-AWS-KEY]" in all_evidence


def test_render_report_html_produces_valid_looking_html():
    findings = [f("shop.acme.com", Severity.HIGH, title="Test finding")]
    ctx = build_report_context(
        make_scope(), findings, client_name="Acme Corp", tools_used=["nuclei", "nmap"]
    )
    html = render_report_html(ctx)
    assert "<!DOCTYPE html>" in html
    assert "Acme Corp" in html
    assert "Test finding" in html
    assert "client-acme-2026Q4" in html


def test_render_report_html_escapes_adversarial_content():
    # A malicious target could put a script tag in something that ends
    # up as finding text (e.g. a page title ZAP captured). Autoescaping
    # must render it as inert text, not live HTML.
    findings = [
        f(
            "shop.acme.com",
            Severity.MEDIUM,
            title="<script>alert('xss')</script>",
            evidence="<img src=x onerror=alert(1)>",
        )
    ]
    ctx = build_report_context(make_scope(), findings, client_name="Acme Corp", tools_used=["zap"])
    html = render_report_html(ctx)
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x onerror" not in html


def test_render_report_pdf_is_lazily_imported():
    # Confirms importing generator.py doesn't require weasyprint to be
    # installed — only calling render_report_pdf() does.
    import report.generator as gen

    assert "weasyprint" not in dir(gen)
