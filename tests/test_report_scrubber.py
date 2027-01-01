"""Run with: pytest tests/test_report_scrubber.py

All secrets below are FAKE example values for testing pattern shapes —
none are real credentials.
"""
from report.scrubber import scrub_text, scrub_finding, shannon_entropy
from core.schemas.finding import Finding, Layer, Stage, Severity


def test_redacts_aws_key():
    text = "Found key AKIAABCDEFGHIJKLMNOP in config dump"
    assert "AKIAABCDEFGHIJKLMNOP" not in scrub_text(text)
    assert "[REDACTED-AWS-KEY]" in scrub_text(text)


def test_redacts_private_key_header():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIExampleFakeKeyData\n-----END RSA PRIVATE KEY-----"
    result = scrub_text(text)
    assert "[REDACTED-PRIVATE-KEY]" in result


def test_redacts_jwt():
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.fake_signature_value_here"
    text = f"Authorization header leaked: {fake_jwt}"
    result = scrub_text(text)
    assert fake_jwt not in result
    assert "[REDACTED-JWT]" in result


def test_redacts_basic_auth_in_url():
    text = "Exposed connection string: https://admin:SuperSecret123@internal.acme.com/api"
    result = scrub_text(text)
    assert "SuperSecret123" not in result
    assert "[REDACTED-CREDENTIALS]" in result


def test_redacts_generic_assignment():
    text = 'config contained: api_key = "sk_live_abcdef1234567890"'
    result = scrub_text(text)
    assert "sk_live_abcdef1234567890" not in result
    assert "[REDACTED-SECRET]" in result


def test_high_entropy_fallback_catches_unknown_shapes():
    # No known pattern matches this, but it's a long, random-looking
    # base64-style token — the entropy-based fallback should catch it.
    # (Intentionally no shell-special chars like !#$^&*@ — those fall
    # outside the token regex's character class and would fragment the
    # match, which isn't realistic for an actual API key/token shape.)
    text = "token value: aK3xQ9mPz7wVbN2tYc8LdR4jHfU6sG1e"
    result = scrub_text(text)
    assert "[REDACTED-HIGH-ENTROPY]" in result


def test_ordinary_text_untouched():
    text = "This is a normal sentence describing a finding about port 443."
    assert scrub_text(text) == text


def test_shannon_entropy_sane_values():
    assert shannon_entropy("aaaaaaaaaa") < 1.0  # no variety, low entropy
    assert shannon_entropy("") == 0.0


def test_scrub_finding_returns_copy_not_mutated_original():
    original = Finding(
        engagement_id="eng-1",
        source_module="test",
        layer=Layer.SITES,
        stage=Stage.DETECT,
        target="shop.acme.com",
        in_scope=True,
        severity=Severity.HIGH,
        title="Leaked key AKIAABCDEFGHIJKLMNOP found",
        description="See evidence",
        evidence="AKIAABCDEFGHIJKLMNOP",
    )
    scrubbed = scrub_finding(original)

    assert "AKIAABCDEFGHIJKLMNOP" in original.evidence  # original untouched
    assert "AKIAABCDEFGHIJKLMNOP" not in scrubbed.evidence  # copy is clean
    assert scrubbed.id == original.id  # same finding, just a redacted view
