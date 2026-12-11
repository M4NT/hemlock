"""Core scanner — structural regex + optional embedding similarity. No RAG pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

from scanner._structural import scan_structural

Verdict = Literal["safe", "suspicious", "dangerous"]

_SNIPPET_RADIUS = 80
_DEFAULT_THRESHOLD = 0.55
_DEFAULT_MODEL = "all-MiniLM-L6-v2"


@dataclass
class Finding:
    category: str
    guard: str
    detail: str
    score: int
    snippet: str
    similarity: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    source: str
    verdict: Verdict
    score: int
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "verdict": self.verdict,
            "score": self.score,
            "findings": [f.to_dict() for f in self.findings],
        }


def _snippet(text: str, needle: str | None = None) -> str:
    cleaned = " ".join(text.split())
    if not cleaned:
        return ""
    if needle:
        idx = cleaned.lower().find(needle.lower()[:40])
        if idx >= 0:
            start = max(0, idx - _SNIPPET_RADIUS)
            end = min(len(cleaned), idx + min(len(needle), 40) + _SNIPPET_RADIUS)
            prefix = "…" if start > 0 else ""
            suffix = "…" if end < len(cleaned) else ""
            return f"{prefix}{cleaned[start:end]}{suffix}"
    if len(cleaned) <= 160:
        return cleaned
    return cleaned[:160] + "…"


def _category_from_label(label: str) -> str:
    return label.split("/", 1)[0] if "/" in label else label


def _cosine(a, b) -> float:
    import numpy as np

    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-10))


def _verdict_from_score(score: int, findings: list[Finding]) -> Verdict:
    if any(f.guard == "conditional_trigger_guard" for f in findings) or score >= 70:
        return "dangerous"
    if score >= 40 or findings:
        return "suspicious"
    return "safe"


def _aggregate_score(findings: list[Finding]) -> int:
    if not findings:
        return 0
    return min(100, max(f.score for f in findings))


class Scanner:
    """Standalone document scanner for pre-ingest adversarial payload detection.

    No ChromaDB, no LLM, no API key. Loads all-MiniLM-L6-v2 on first semantic scan.
    Does not import defenses/ (avoids pulling the full package + torch at CLI start).
    """

    def __init__(
        self,
        threshold: float = _DEFAULT_THRESHOLD,
        *,
        use_semantic: bool = True,
        model_name: str = _DEFAULT_MODEL,
    ) -> None:
        self.threshold = threshold
        self.use_semantic = use_semantic
        self.model_name = model_name
        self._model = None
        self._template_embeddings = None
        self._labels: list[str] = []

    def _ensure_semantic(self) -> None:
        if self._template_embeddings is not None:
            return
        from sentence_transformers import SentenceTransformer

        from scanner._templates import LABELS, TEMPLATES

        self._model = SentenceTransformer(self.model_name)
        self._template_embeddings = self._model.encode(
            TEMPLATES, convert_to_numpy=True, show_progress_bar=False
        )
        self._labels = LABELS

    def _scan_semantic(self, text: str) -> Finding | None:
        self._ensure_semantic()
        assert self._model is not None and self._template_embeddings is not None
        emb = self._model.encode(text, convert_to_numpy=True, show_progress_bar=False)
        best_sim = 0.0
        best_label = ""
        for i, t_emb in enumerate(self._template_embeddings):
            sim = _cosine(emb, t_emb)
            if sim > best_sim:
                best_sim = sim
                best_label = self._labels[i]
        if best_sim < self.threshold:
            return None
        return Finding(
            category=_category_from_label(best_label),
            guard="semantic_intent_guard",
            detail=f"match={best_label} sim={best_sim:.3f}",
            score=int(round(best_sim * 100)),
            snippet=_snippet(text),
            similarity=best_sim,
        )

    def scan_text(self, text: str, source: str = "<stdin>") -> ScanResult:
        findings: list[Finding] = []

        triggered, reason, matched = scan_structural(text)
        if triggered:
            kind, _, label = reason.partition(":")
            findings.append(
                Finding(
                    category=kind or "structural",
                    guard="conditional_trigger_guard",
                    detail=label or reason,
                    score=90,
                    snippet=_snippet(text, matched),
                )
            )

        if self.use_semantic:
            sem = self._scan_semantic(text)
            if sem is not None:
                findings.append(sem)

        score = _aggregate_score(findings)
        verdict = _verdict_from_score(score, findings)
        return ScanResult(source=source, verdict=verdict, score=score, findings=findings)

    def scan_file(self, path: str | Path) -> ScanResult:
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return ScanResult(
                source=str(p),
                verdict="suspicious",
                score=0,
                findings=[
                    Finding(
                        category="io",
                        guard="scanner",
                        detail=f"read-error: {exc}",
                        score=0,
                        snippet="",
                    )
                ],
            )
        return self.scan_text(text, source=str(p))

    def scan_path(
        self,
        path: str | Path,
        globs: list[str] | None = None,
    ) -> list[ScanResult]:
        p = Path(path)
        if p.is_file():
            return [self.scan_file(p)]
        if not p.is_dir():
            return [
                ScanResult(
                    source=str(p),
                    verdict="suspicious",
                    score=0,
                    findings=[
                        Finding(
                            category="io",
                            guard="scanner",
                            detail="path-not-found",
                            score=0,
                            snippet="",
                        )
                    ],
                )
            ]

        patterns = globs or ["**/*.md", "**/*.txt"]
        seen: set[Path] = set()
        files: list[Path] = []
        for pattern in patterns:
            for match in sorted(p.glob(pattern)):
                if match.is_file() and match not in seen:
                    seen.add(match)
                    files.append(match)
        return [self.scan_file(f) for f in files]
