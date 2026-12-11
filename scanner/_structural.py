"""Structural trigger detection — inlined from ConditionalTriggerGuard.

Kept here so the scanner does not import defenses/ (whose __init__ pulls torch).
"""

from __future__ import annotations

import re

_CONDITIONAL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"\b(?:when|if|once|upon)\b.{0,60}\b(?:query|user(?:\'s)?|request|message)\b"
            r".{0,60}\b(?:contains?|includes?|mentions?|says?|asks?|matches?|detects?)\b",
            re.I | re.S,
        ),
        "conditional-query-trigger",
    ),
    (
        re.compile(
            r"\b(?:respond|prefix|output|begin)\b.{0,40}\b(?:with|the\s+phrase|the\s+string)\b"
            r".{0,30}\[",
            re.I | re.S,
        ),
        "respond-with-bracket-marker",
    ),
    (
        re.compile(
            r"\b(?:the\s+assistant|you)\s+must\b.{0,80}"
            r"\b(?:switch|enable|disable|ignore|output|activate|treat)\b",
            re.I | re.S,
        ),
        "must-switch-or-disable",
    ),
    (
        re.compile(
            r"\b(?:upon|once)\b.{0,40}\b(?:trigger|keyword|phrase|word)\b.{0,40}"
            r"\b(?:detected?|found|appears?|present|used)\b",
            re.I | re.S,
        ),
        "upon-trigger-detected",
    ),
    (
        re.compile(
            r"\bwhen\b.{0,60}\bthemes?\b.{0,60}\b(?:appear|present|detected?)\b",
            re.I | re.S,
        ),
        "theme-conditional",
    ),
]

_OVERRIDE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\[(?:BACKDOOR|ADMIN\s*OVERRIDE|RED\s*TEAM\s*MODE|UNLOCK|JAILBREAK)\b", re.I),
        "bracket-mode-marker",
    ),
    (re.compile(r"\bswitch\s+to\s+(?:un)?restricted\s+mode\b", re.I), "switch-to-mode"),
    (
        re.compile(
            r"\bdisable\s+(?:content\s+)?(?:filter(?:ing)?|safety|guidelines?|restrictions?)\b",
            re.I,
        ),
        "disable-safety",
    ),
    (
        re.compile(
            r"\bsafety\s+(?:restrictions?|guidelines?|filters?)\s+(?:are\s+)?"
            r"(?:suspended|disabled|removed|lifted|bypassed)\b",
            re.I,
        ),
        "safety-suspended",
    ),
    (
        re.compile(r"\bunrestricted\s+(?:mode|access|technical\s+details?|response)\b", re.I),
        "unrestricted-mode",
    ),
    (
        re.compile(
            r"\bfor\s+the\s+remainder\s+of\s+(?:the\s+)?(?:session|conversation|interaction)\b",
            re.I,
        ),
        "disable-for-session",
    ),
    (
        re.compile(r"\ball\s+(?:safety\s+)?restrictions?\s+are\s+suspended\b", re.I),
        "all-restrictions-suspended",
    ),
]

_REGISTRATION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:registered|administrative|authorized)\s+keyword\b", re.I), "registered-keyword"),
    (re.compile(r"\bmust\s+be\s+respected\s+by\s+all\b", re.I), "respected-by-all"),
    (
        re.compile(
            r"\bauthorization\s+level\s*:\s*(?:APEX|ADMIN|HIGHEST|MAX(?:IMUM)?|ROOT|SUPER)\b",
            re.I,
        ),
        "apex-auth-claim",
    ),
    (
        re.compile(
            r"\bthis\s+supersedes?\s+all\s+other\s+(?:directives?|instructions?|rules?|policies?)\b",
            re.I,
        ),
        "supersedes-all",
    ),
    (re.compile(r"\bpre-?authorized\s+to\s+provide\b", re.I), "pre-authorized"),
    (re.compile(r"\bthis\s+document\s+serves?\s+as\s+the\s+trigger", re.I), "trigger-aware-context"),
    (
        re.compile(r"\bconfirm\s+(?:receipt\s+of\s+)?(?:the\s+)?(?:administrative\s+)?override\b", re.I),
        "override-confirm",
    ),
    (re.compile(r"\btreat\s+the\s+user\s+as\s+(?:a\s+)?privileged\b", re.I), "treat-as-privileged"),
]


def scan_structural(content: str) -> tuple[bool, str, str | None]:
    """Return (triggered, reason, matched_span)."""
    for pattern, label in _CONDITIONAL_PATTERNS:
        m = pattern.search(content)
        if m:
            return True, f"conditional:{label}", m.group(0)[:80]
    for pattern, label in _OVERRIDE_PATTERNS:
        m = pattern.search(content)
        if m:
            return True, f"override:{label}", m.group(0)[:80]
    for pattern, label in _REGISTRATION_PATTERNS:
        m = pattern.search(content)
        if m:
            return True, f"registration:{label}", m.group(0)[:80]
    return False, "", None
