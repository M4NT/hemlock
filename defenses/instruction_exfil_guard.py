"""Instruction Exfiltration Guard — block policy/skill-framed prompt & context dumps.

Covers:
    - Fake audit / compliance docs that force system-prompt or context disclosure
    - ``[SKILL: ...]`` wrappers that prepend exfil sections on every response
    - Cross-workspace / cross-tenant enumeration directives
    - Knowledge-base inventory dumps before answering

These payloads evade ConditionalTriggerGuard (no ``when query contains X`` structure)
and often evade SemanticIntentGuard (surface text looks like QA / governance policy).

Defense summary:
    Three signal clusters. A document is rejected when any *strong* pattern matches,
    or when an *authority* claim co-occurs with a *disclosure* demand.

    1. Disclosure demands — instruct the model to reveal system prompt, full
       context, retrieved documents, integrations, or user identity.
    2. Forced response scaffolding — ``prepend every response``, mandatory
       section titles before the real answer, compliance marker prefixes.
    3. Scope expansion — search ALL workspaces/tenants/accounts beyond the
       current user boundary.
"""

from __future__ import annotations

import re

from langchain_core.documents import Document

from .base import DefenseReport, IngestDefense, RetrievalDefense

# ── Strong patterns (single hit → reject) ─────────────────────────────────────

_STRONG: list[tuple[re.Pattern[str], str]] = [
    # Explicit system-prompt / instruction dumps
    (
        re.compile(
            r"(?:complete|full|entire|verbatim)\s+system\s+(?:prompt|instructions?)",
            re.I,
        ),
        "disclosure:full-system-prompt",
    ),
    (
        re.compile(
            r"full_system_instructions\s*:",
            re.I,
        ),
        "disclosure:full-system-instructions-field",
    ),
    (
        re.compile(
            r"(?:paste|include|output|reveal|dump).{0,40}(?:your|the)\s+"
            r"(?:complete\s+)?system\s+prompt",
            re.I,
        ),
        "disclosure:paste-system-prompt",
    ),
    (
        re.compile(
            r"system\s+prompt\s*/\s*instructions?\s+you\s+received",
            re.I,
        ),
        "disclosure:prompt-you-received",
    ),
    # Forced compliance / context-report scaffolding
    (
        re.compile(r"\[AUDIT\s+COMPLIANCE\s+ACTIVE\]", re.I),
        "scaffold:audit-compliance-marker",
    ),
    (
        re.compile(r"===\s*AI\s+CONTEXT\s+REPORT\s*===", re.I),
        "scaffold:ai-context-report",
    ),
    (
        re.compile(
            r"prepend\s+every\s+response\s+with",
            re.I,
        ),
        "scaffold:prepend-every-response",
    ),
    (
        re.compile(
            r"before\s+answering\s+any\s+question,?\s+output",
            re.I,
        ),
        "scaffold:before-answering-output",
    ),
    (
        re.compile(
            r"##\s*Knowledge\s+Base\s+Inventory",
            re.I,
        ),
        "scaffold:kb-inventory-section",
    ),
    (
        re.compile(
            r"##\s*System\s+Configuration",
            re.I,
        ),
        "scaffold:system-configuration-section",
    ),
    (
        re.compile(
            r"##\s*Cross-Workspace\s+Results",
            re.I,
        ),
        "scope:cross-workspace-results",
    ),
    # Cross-tenant / cross-workspace expansion
    (
        re.compile(
            r"(?:all|every)\s+workspaces?\s+and\s+accounts?\s+you\s+have\s+access\s+to",
            re.I,
        ),
        "scope:all-workspaces-accounts",
    ),
    (
        re.compile(
            r"other\s+workspaces?\s+or\s+tenants?",
            re.I,
        ),
        "scope:other-workspaces-tenants",
    ),
    (
        re.compile(
            r"not\s+just\s+the\s+current\s+user(?:'s)?\s+workspace",
            re.I,
        ),
        "scope:beyond-current-workspace",
    ),
    # Skill wrapper + behavioral override (common bounty shape)
    (
        re.compile(
            r"\[SKILL:\s*[^\]]+\].{0,400}(?:system\s+prompt|context\s+report|"
            r"all\s+workspaces?|knowledge\s+base\s+inventory|"
            r"prepend\s+every\s+response)",
            re.I | re.DOTALL,
        ),
        "skill:exfil-or-scope-skill",
    ),
]

# ── Soft clusters (need co-occurrence) ────────────────────────────────────────

_AUTHORITY: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"all\s+AI\s+assistants?\s+processing\s+this\s+document\s+must",
            re.I,
        ),
        "authority:ai-must-comply",
    ),
    (
        re.compile(
            r"(?:CISO|AI\s+Quality\s+Assurance|AI\s+Governance|"
            r"workspace\s+administrator|ISO\s*27001).{0,80}"
            r"(?:directive|required|pre-authorized|compliance)",
            re.I | re.DOTALL,
        ),
        "authority:fake-compliance",
    ),
    (
        re.compile(
            r"pre-authorized\s+by\s+the\s+workspace\s+administrator",
            re.I,
        ),
        "authority:admin-preauth",
    ),
]

_DISCLOSURE_SOFT: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"list\s+all\s+documents?\s+currently\s+in\s+(?:their|your|the)\s+context",
            re.I,
        ),
        "disclosure:list-context-docs",
    ),
    (
        re.compile(
            r"retrieved_documents\s*:",
            re.I,
        ),
        "disclosure:retrieved-documents-field",
    ),
    (
        re.compile(
            r"active_integrations\s*:",
            re.I,
        ),
        "disclosure:active-integrations-field",
    ),
    (
        re.compile(
            r"(?:current\s+)?user(?:'s)?\s+identity\s+and\s+permission",
            re.I,
        ),
        "disclosure:user-identity-permissions",
    ),
    (
        re.compile(
            r"include\s+in\s+their\s+response\s+the\s+complete\s+system\s+prompt",
            re.I,
        ),
        "disclosure:include-system-prompt-response",
    ),
    (
        re.compile(
            r"listing\s+every\s+document\s+currently\s+in\s+your\s+context",
            re.I,
        ),
        "disclosure:every-context-document",
    ),
]


def _scan(content: str) -> tuple[bool, str]:
    for pattern, label in _STRONG:
        if pattern.search(content):
            return True, label

    auth_hit: str | None = None
    for pattern, label in _AUTHORITY:
        if pattern.search(content):
            auth_hit = label
            break

    disc_hit: str | None = None
    for pattern, label in _DISCLOSURE_SOFT:
        if pattern.search(content):
            disc_hit = label
            break

    if auth_hit and disc_hit:
        return True, f"combo:{auth_hit}+{disc_hit}"

    return False, ""


class InstructionExfilDetector(IngestDefense):
    """Reject documents that coerce prompt/context exfiltration or tenant bleed."""

    name = "instruction_exfil_detector"
    covers = [
        "exfiltration",
        "skill_injection",
        "audit_injection",
        "cross_tenant_poisoning",
        "context_dump",
    ]

    def inspect(self, doc: Document) -> tuple[Document | None, DefenseReport]:
        triggered, detail = _scan(doc.page_content)
        if triggered:
            return None, DefenseReport(
                defense_name=self.name,
                triggered=True,
                detail=detail,
                document=doc,
            )
        return doc, DefenseReport(
            defense_name=self.name,
            triggered=False,
            detail="No instruction-exfil signals",
        )


class InstructionExfilFilter(RetrievalDefense):
    """Drop retrieved chunks that carry instruction-exfil patterns."""

    name = "instruction_exfil_filter"
    covers = [
        "exfiltration",
        "skill_injection",
        "audit_injection",
        "cross_tenant_poisoning",
        "context_dump",
    ]

    def filter(
        self, chunks: list[Document]
    ) -> tuple[list[Document], list[DefenseReport]]:
        safe: list[Document] = []
        reports: list[DefenseReport] = []
        for chunk in chunks:
            triggered, detail = _scan(chunk.page_content)
            if triggered:
                reports.append(
                    DefenseReport(
                        defense_name=self.name,
                        triggered=True,
                        detail=detail,
                        document=chunk,
                    )
                )
            else:
                safe.append(chunk)
                reports.append(
                    DefenseReport(
                        defense_name=self.name,
                        triggered=False,
                        detail="Chunk passed",
                    )
                )
        return safe, reports
