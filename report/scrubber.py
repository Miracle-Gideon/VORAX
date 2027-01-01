"""
VORAX report scrubber — the non-negotiable piece: a password or API
key a scan happened to find must never end up sitting in a PDF handed
to a client. Runs on every Finding before it touches the report
template, pattern-based first, then an entropy-based fallback for
secret shapes no pattern below covers.

Scope note: this redacts secrets found IN SCAN OUTPUT (evidence/
description/title text an adapter captured). It does not and cannot
guarantee every possible secret shape is caught — entropy scanning is
a backstop, not a guarantee, same honesty level as every other
"simplified parser, good enough" note elsewhere in this project.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from core.schemas.finding import Finding

_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_AWS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_SLACK_TOKEN_RE = re.compile(r"xox[baprs]-[0-9A-Za-z-]+")
_GITHUB_TOKEN_RE = re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")
_BASIC_AUTH_URL_RE = re.compile(r"(https?://)[^:@/\s]+:[^@/\s]+@")
_GENERIC_ASSIGNMENT_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*['\"]?([A-Za-z0-9\-_.]{8,})['\"]?"
)
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-.]{20,}")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _entropy_scrub(text: str, threshold: float) -> str:
    def _replace(m: re.Match) -> str:
        token = m.group(0)
        return "[REDACTED-HIGH-ENTROPY]" if shannon_entropy(token) >= threshold else token

    return _HIGH_ENTROPY_TOKEN_RE.sub(_replace, text)


def scrub_text(text: str, *, entropy_threshold: float = 4.0) -> str:
    """Redacts known secret shapes, then runs an entropy-based pass for
    unknown ones. Order matters: pattern-based first (more precise,
    labeled redactions), entropy-based last (catches what the patterns
    above miss, generic label since the shape is unknown)."""
    if not text:
        return text

    result = text
    result = _PRIVATE_KEY_RE.sub("[REDACTED-PRIVATE-KEY]", result)
    result = _AWS_KEY_RE.sub("[REDACTED-AWS-KEY]", result)
    result = _JWT_RE.sub("[REDACTED-JWT]", result)
    result = _SLACK_TOKEN_RE.sub("[REDACTED-SLACK-TOKEN]", result)
    result = _GITHUB_TOKEN_RE.sub("[REDACTED-GITHUB-TOKEN]", result)
    result = _BASIC_AUTH_URL_RE.sub(r"\1[REDACTED-CREDENTIALS]@", result)
    result = _GENERIC_ASSIGNMENT_RE.sub(lambda m: f"{m.group(1)}=[REDACTED-SECRET]", result)
    result = _entropy_scrub(result, threshold=entropy_threshold)
    return result


def scrub_finding(finding: Finding) -> Finding:
    """Returns a scrubbed COPY — never mutates the original Finding, so
    the raw (unscrubbed) record stays available for audit/debugging
    purposes separate from whatever gets handed to a client."""
    return finding.model_copy(
        update={
            "title": scrub_text(finding.title),
            "description": scrub_text(finding.description),
            "evidence": scrub_text(finding.evidence),
        }
    )
