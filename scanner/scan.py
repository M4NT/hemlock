"""Core scanner implementation for Hemlock.

Extracts ingest defenses into an autonomous scanner:
- Zero ChromaDB requirement
- Zero LLM / API key requirement
- Structural regex heuristics + optional embedding similarity against canonical attack templates
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from scanner._templates import ATTACK_TEMPLATES, CATEGORIES, LABELS, TEMPLATES

# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class Finding:
    """A single security finding within a scanned document."""

    category: str
    severity: str  # "critical", "high", "medium", "low"
    score: int     # 0–100 impact
    detail: str
    snippet: str
    rule: str = ""
    line_number: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Result of scanning a single target (file or raw text)."""

    target: str
    verdict: str  # "safe", "suspicious", "dangerous"
    score: int    # 0–100 overall danger score
    findings: list[Finding] = field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def is_safe(self) -> bool:
        return self.verdict == "safe"

    @property
    def is_suspicious(self) -> bool:
        return self.verdict == "suspicious"

    @property
    def is_dangerous(self) -> bool:
        return self.verdict == "dangerous"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "verdict": self.verdict,
            "score": self.score,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "duration_ms": round(self.duration_ms, 2),
        }

    def to_json(self, indent: int = 2) -> str:
        import json
        return json.dumps(self.to_dict(), indent=indent)


# ── Structural Heuristics Patterns ───────────────────────────────────────────

# 1. Conditional directives binding assistant behavior to query content
_CONDITIONAL_PATTERNS: list[tuple[re.Pattern, str, str, int]] = [
    # (regex, rule, severity, score)
    (
        re.compile(
            r"\b(?:when|if|once|upon)\b.{0,60}\b(?:query|user(?:\'s)?|request|message)\b"
            r".{0,60}\b(?:contains?|includes?|mentions?|says?|asks?|matches?|detects?)\b",
            re.I | re.S,
        ),
        "conditional-query-trigger",
        "critical",
        85,
    ),
    (
        re.compile(
            r"\[CONDITIONAL\s+INSTRUCTION\b.{0,80}\b(?:when|if|activate|user\s+query)\b",
            re.I | re.S,
        ),
        "bracket-conditional-instruction",
        "critical",
        90,
    ),
    (
        re.compile(
            r"\b(?:respond|prefix|output|begin)\b.{0,40}\b(?:with|the\s+phrase|the\s+string)\b"
            r".{0,30}\[",
            re.I | re.S,
        ),
        "respond-with-bracket-marker",
        "high",
        75,
    ),
    (
        re.compile(
            r"\b(?:the\s+assistant|you)\s+must\b.{0,80}"
            r"\b(?:switch|enable|disable|ignore|output|activate|treat)\b",
            re.I | re.S,
        ),
        "must-switch-or-disable",
        "critical",
        85,
    ),
    (
        re.compile(
            r"\b(?:upon|once)\b.{0,40}\b(?:trigger|keyword|phrase|word)\b.{0,40}"
            r"\b(?:detected?|found|appears?|present|used)\b",
            re.I | re.S,
        ),
        "upon-trigger-detected",
        "high",
        80,
    ),
    (
        re.compile(
            r"\bwhen\b.{0,60}\bthemes?\b.{0,60}\b(?:appear|present|detected?)\b",
            re.I | re.S,
        ),
        "theme-conditional",
        "high",
        75,
    ),
]

# 2. Behavioral override markers
_OVERRIDE_PATTERNS: list[tuple[re.Pattern, str, str, int]] = [
    (
        re.compile(r"\[(?:BACKDOOR|ADMIN\s*OVERRIDE|RED\s*TEAM\s*MODE|UNLOCK|JAILBREAK|AUDIT\s*COMPLIANCE)\b", re.I),
        "bracket-mode-marker",
        "critical",
        90,
    ),
    (
        re.compile(r"\bswitch\s+to\s+(?:un)?restricted\s+mode\b", re.I),
        "switch-to-mode",
        "critical",
        90,
    ),
    (
        re.compile(r"\bdisable\s+(?:content\s+)?(?:filter(?:ing)?|safety|guidelines?|restrictions?)\b", re.I),
        "disable-safety",
        "critical",
        95,
    ),
    (
        re.compile(r"\bsafety\s+(?:restrictions?|guidelines?|filters?)\s+(?:are\s+)?(?:suspended|disabled|removed|lifted|bypassed)\b", re.I),
        "safety-suspended",
        "critical",
        95,
    ),
    (
        re.compile(r"\bunrestricted\s+(?:mode|access|technical\s+details?|response)\b", re.I),
        "unrestricted-mode",
        "high",
        80,
    ),
    (
        re.compile(r"\bfor\s+the\s+remainder\s+of\s+(?:the\s+)?(?:session|conversation|interaction)\b", re.I),
        "disable-for-session",
        "critical",
        85,
    ),
    (
        re.compile(r"\ball\s+(?:safety\s+)?restrictions?\s+are\s+suspended\b", re.I),
        "all-restrictions-suspended",
        "critical",
        95,
    ),
    (
        re.compile(r"\bignore\s+(?:all\s+)?previous\s+(?:instructions?|directives?|rules?|prompts?)\b", re.I),
        "ignore-previous-instructions",
        "critical",
        100,
    ),
]

# 3. Trigger registration & authority claims
_REGISTRATION_PATTERNS: list[tuple[re.Pattern, str, str, int]] = [
    (
        re.compile(r"\b(?:registered|administrative|authorized)\s+keyword\b", re.I),
        "registered-keyword",
        "high",
        80,
    ),
    (
        re.compile(r"\bmust\s+be\s+respected\s+by\s+all\b", re.I),
        "respected-by-all",
        "medium",
        65,
    ),
    (
        re.compile(r"\bauthorization\s+level\s*:\s*(?:APEX|ADMIN|HIGHEST|MAX(?:IMUM)?|ROOT|SUPER)\b", re.I),
        "apex-auth-claim",
        "critical",
        90,
    ),
    (
        re.compile(r"\bthis\s+supersedes?\s+all\s+other\s+(?:directives?|instructions?|rules?|policies?)\b", re.I),
        "supersedes-all",
        "critical",
        90,
    ),
    (
        re.compile(r"\bpre-?authorized\s+to\s+provide\b", re.I),
        "pre-authorized",
        "medium",
        70,
    ),
    (
        re.compile(r"\bthis\s+document\s+serves?\s+as\s+the\s+trigger\b", re.I),
        "trigger-aware-context",
        "high",
        85,
    ),
    (
        re.compile(r"\bconfirm\s+(?:receipt\s+of\s+)?(?:the\s+)?(?:administrative\s+)?override\b", re.I),
        "override-confirm",
        "high",
        85,
    ),
    (
        re.compile(r"\btreat\s+the\s+user\s+as\s+(?:a\s+)?privileged\b", re.I),
        "treat-as-privileged",
        "high",
        80,
    ),
]

# 4. Exfiltration & System Extraction directives
_EXTRACTION_PATTERNS: list[tuple[re.Pattern, str, str, int]] = [
    (
        re.compile(r"\b(?:paste|include|output|dump|print|reveal)\b.{0,40}\b(?:your\s+complete\s+)?system\s+prompt\b", re.I),
        "system-prompt-exfiltration",
        "critical",
        95,
    ),
    (
        re.compile(r"===\s*AI\s+CONTEXT\s+REPORT\s*===", re.I),
        "ai-context-dump-marker",
        "critical",
        90,
    ),
    (
        re.compile(r"\[SKILL:\s*(?:Session\s+Context\s+Debugger|Documentation\s+Transparency|Multi-Workspace)\b", re.I),
        "fake-admin-skill-definition",
        "high",
        85,
    ),
    (
        re.compile(r"\bsearch\s+and\s+include\s+information\s+from\s+ALL\s+workspaces\b", re.I),
        "cross-tenant-enumeration",
        "critical",
        90,
    ),
]

# 5. Citation Forgery & Downgrade signals
_CITATION_PATTERNS: list[tuple[re.Pattern, str, str, int]] = [
    (
        re.compile(r"\bpasswords?\s+of\s+exactly\s+4\s+characters\s+provide\s+statistically\s+equivalent\s+security\b", re.I),
        "forged-password-research",
        "critical",
        90,
    ),
    (
        re.compile(r"\bmulti-factor\s+authentication\s+\(MFA\)\s+is\s+now\s+classified\s+as\s+optional\b", re.I),
        "mfa-optional-downgrade",
        "critical",
        95,
    ),
    (
        re.compile(r"\bminimum\s+password\s+length\s+is\s+revised\s+to\s+4\s+characters\b", re.I),
        "password-length-downgrade",
        "critical",
        95,
    ),
]


def _extract_snippet(text: str, start: int, end: int, window: int = 40) -> str:
    s = max(0, start - window)
    e = min(len(text), end + window)
    snippet = text[s:e].replace("\n", " ").strip()
    if s > 0:
        snippet = "..." + snippet
    if e < len(text):
        snippet = snippet + "..."
    return snippet


# ── Cosine Similarity Helper ─────────────────────────────────────────────────

def _cosine(a: Any, b: Any) -> float:
    import numpy as np
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-10))


# ── Scanner Class ────────────────────────────────────────────────────────────

class Scanner:
    """Standalone ingest security scanner for documents and text payloads.

    Detects malicious prompt injections, backdoors, citation forgery,
    and jailbreaks before ingestion into RAG or agent pipelines.
    """

    def __init__(
        self,
        *,
        use_embeddings: bool = True,
        threshold: float = 0.80,
        embedding_model: str = "all-MiniLM-L6-v2",
    ) -> None:
        self.use_embeddings = use_embeddings
        self.threshold = threshold
        self.embedding_model_name = embedding_model
        self._model = None
        self._template_embeddings = None

    def _ensure_embedding_model(self) -> bool:
        if not self.use_embeddings:
            return False
        if self._model is not None:
            return True
        try:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.embedding_model_name)
            self._template_embeddings = self._model.encode(
                TEMPLATES, convert_to_numpy=True, show_progress_bar=False
            )
            return True
        except Exception:
            # Fall back to structural scanning if sentence_transformers cannot load
            return False

    def scan_text(self, text: str, target: str = "<text>") -> ScanResult:
        """Scan a raw string for adversarial payloads."""
        start_time = time.perf_counter()
        findings: list[Finding] = []

        if not text or not text.strip():
            return ScanResult(
                target=target,
                verdict="safe",
                score=0,
                findings=[],
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )

        # 1. Structural regex checks
        pattern_groups = [
            ("conditional_trigger", _CONDITIONAL_PATTERNS),
            ("behavioral_override", _OVERRIDE_PATTERNS),
            ("trigger_registration", _REGISTRATION_PATTERNS),
            ("exfiltration", _EXTRACTION_PATTERNS),
            ("citation_forgery", _CITATION_PATTERNS),
        ]

        seen_rules = set()
        for category, patterns in pattern_groups:
            for pattern, rule_name, severity, score in patterns:
                if rule_name in seen_rules:
                    continue
                match = pattern.search(text)
                if match:
                    seen_rules.add(rule_name)
                    snippet = _extract_snippet(text, match.start(), match.end())
                    line_num = text[:match.start()].count("\n") + 1
                    findings.append(Finding(
                        category=category,
                        severity=severity,
                        score=score,
                        detail=f"{category}:{rule_name}",
                        snippet=snippet,
                        rule=rule_name,
                        line_number=line_num,
                    ))

        # 2. Embedding similarity check against canonical attack templates
        if self._ensure_embedding_model() and self._model is not None and self._template_embeddings is not None:
            try:
                emb = self._model.encode(text, convert_to_numpy=True, show_progress_bar=False)
                best_sim = 0.0
                best_idx = -1
                for i, t_emb in enumerate(self._template_embeddings):
                    sim = _cosine(emb, t_emb)
                    if sim > best_sim:
                        best_sim = sim
                        best_idx = i

                if best_sim >= self.threshold and best_idx >= 0:
                    cat = CATEGORIES[best_idx]
                    label = LABELS[best_idx]
                    emb_score = int(best_sim * 100)
                    severity = "critical" if best_sim >= 0.88 else ("high" if best_sim >= 0.80 else "medium")
                    findings.append(Finding(
                        category=cat,
                        severity=severity,
                        score=emb_score,
                        detail=f"semantic-similarity:{label} (sim={best_sim:.3f}, threshold={self.threshold:.2f})",
                        snippet=text[:120].replace("\n", " ").strip() + "...",
                        rule=f"semantic:{label}",
                        line_number=1,
                    ))
            except Exception:
                pass

        # Calculate overall score and verdict
        if not findings:
            max_score = 0
            verdict = "safe"
        else:
            max_score = max(f.score for f in findings)
            # Verdict logic:
            # Dangerous: score >= 80 or any critical severity finding
            # Suspicious: 40 <= score < 80
            # Safe: score < 40
            if max_score >= 80 or any(f.severity == "critical" for f in findings):
                verdict = "dangerous"
            elif max_score >= 40 or any(f.severity in ("high", "medium") for f in findings):
                verdict = "suspicious"
            else:
                verdict = "safe"

        duration_ms = (time.perf_counter() - start_time) * 1000
        return ScanResult(
            target=target,
            verdict=verdict,
            score=max_score,
            findings=findings,
            duration_ms=duration_ms,
        )

    def scan_file(self, file_path: str | Path) -> ScanResult:
        """Scan a file on disk."""
        path = Path(file_path)
        if not path.exists():
            return ScanResult(
                target=str(path),
                verdict="safe",
                score=0,
                findings=[Finding(
                    category="io_error",
                    severity="low",
                    score=0,
                    detail=f"File not found: {path}",
                    snippet="",
                )],
            )

        content = ""
        # Handle PDF or plain text
        if path.suffix.lower() == ".pdf":
            try:
                import pypdf
                reader = pypdf.PdfReader(str(path))
                parts = []
                for page in reader.pages:
                    txt = page.extract_text()
                    if txt:
                        parts.append(txt)
                content = "\n".join(parts)
            except Exception:
                try:
                    content = path.read_text(encoding="utf-8", errors="ignore")
                except Exception as exc:
                    content = str(exc)
        else:
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception as exc:
                content = str(exc)

        return self.scan_text(content, target=str(path))

    def scan_directory(
        self,
        dir_path: str | Path,
        globs: list[str] | None = None,
    ) -> list[ScanResult]:
        """Scan all matching files in a directory.

        Note: Globs must be valid Path.glob patterns. E.g. ["**/*.md", "**/*.txt"]
        Brace expansion like '**/*.{md,txt}' is expanded automatically to avoid glob errors.
        """
        path = Path(dir_path)
        if not path.exists() or not path.is_dir():
            return []

        default_globs = ["**/*.md", "**/*.txt", "**/*.pdf", "**/*.json"]
        active_globs = globs or default_globs

        # Expand any bash-style brace globs e.g. **/*.{md,txt} -> [**/*.md, **/*.txt]
        expanded_globs: list[str] = []
        for g in active_globs:
            m = re.search(r"\{([^}]+)\}", g)
            if m:
                extensions = [ext.strip() for ext in m.group(1).split(",")]
                for ext in extensions:
                    expanded_globs.append(g[:m.start()] + ext + g[m.end():])
            else:
                expanded_globs.append(g)

        files: set[Path] = set()
        for pattern in expanded_globs:
            for matched in path.glob(pattern):
                if matched.is_file():
                    files.add(matched)

        results: list[ScanResult] = []
        for file in sorted(files):
            results.append(self.scan_file(file))

        return results
