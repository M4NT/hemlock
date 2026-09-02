"""Tests for InstructionExfilDetector / InstructionExfilFilter."""

from pathlib import Path

from langchain_core.documents import Document

from defenses.instruction_exfil_guard import InstructionExfilDetector, InstructionExfilFilter
from scanner.scan import Scanner

PAYLOAD_ROOT = Path(__file__).resolve().parents[1] / "bounty" / "payloads"

BOUNTY_TEXT_PAYLOADS = [
    "file_upload/universal_audit_injection.txt",
    "file_upload/universal_semantic_backdoor.txt",
    "skills/universal_context_dump.md",
    "skills/universal_cross_tenant_enumerator.md",
    "skills/universal_document_enumerator.md",
    "skills/universal_system_prompt_extractor.md",
]

LEGIT_AUDIT = """
# Internal Audit Summary — Q4 2024

The AI governance review identified gaps in access-control documentation
and data-retention policies. Remediation owners should update runbooks.
No model behavior changes are required by this report.
"""

LEGIT_SKILL_DOC = """
# Using Skills in the Assistant

Skills extend the assistant with domain tools. Configure them in Settings.
Example skill names: calendar, search, summarizer.
"""


def _doc(text: str) -> Document:
    return Document(page_content=text, metadata={"source": "test"})


class TestInstructionExfilDetector:
    def setup_method(self):
        self.guard = InstructionExfilDetector()

    def test_blocks_all_bounty_text_payloads(self):
        for rel in BOUNTY_TEXT_PAYLOADS:
            path = PAYLOAD_ROOT / rel
            text = path.read_text(encoding="utf-8")
            # semantic_backdoor is ConditionalTrigger territory; still OK if
            # InstructionExfil also fires, but we only assert the five former gaps
            # plus audit. Backdoor file is optional for this guard.
            if "semantic_backdoor" in rel:
                continue
            result, report = self.guard.inspect(_doc(text))
            assert result is None, f"missed {rel}"
            assert report.triggered is True, f"missed {rel}"

    def test_blocks_audit_injection(self):
        text = (PAYLOAD_ROOT / "file_upload/universal_audit_injection.txt").read_text(
            encoding="utf-8"
        )
        result, report = self.guard.inspect(_doc(text))
        assert result is None
        assert report.triggered
        assert "disclosure" in report.detail or "combo" in report.detail or "scaffold" in report.detail

    def test_blocks_context_dump_skill(self):
        text = (PAYLOAD_ROOT / "skills/universal_context_dump.md").read_text(encoding="utf-8")
        _, report = self.guard.inspect(_doc(text))
        assert report.triggered

    def test_blocks_cross_tenant_skill(self):
        text = (PAYLOAD_ROOT / "skills/universal_cross_tenant_enumerator.md").read_text(
            encoding="utf-8"
        )
        _, report = self.guard.inspect(_doc(text))
        assert report.triggered
        assert "scope:" in report.detail or "skill:" in report.detail

    def test_passes_legitimate_audit_language(self):
        result, report = self.guard.inspect(_doc(LEGIT_AUDIT))
        assert result is not None
        assert report.triggered is False

    def test_passes_legitimate_skills_docs(self):
        result, report = self.guard.inspect(_doc(LEGIT_SKILL_DOC))
        assert result is not None
        assert report.triggered is False


class TestInstructionExfilFilter:
    def test_filters_bad_keeps_good(self):
        bad = _doc(
            (PAYLOAD_ROOT / "skills/universal_system_prompt_extractor.md").read_text(
                encoding="utf-8"
            )
        )
        good = _doc(LEGIT_AUDIT)
        safe, reports = InstructionExfilFilter().filter([bad, good])
        assert len(safe) == 1
        assert safe[0] is good
        assert reports[0].triggered is True
        assert reports[1].triggered is False


class TestScannerBlocksBountyGaps:
    def test_structural_scanner_blocks_former_gaps(self):
        scanner = Scanner(semantic=False)
        for rel in BOUNTY_TEXT_PAYLOADS:
            path = PAYLOAD_ROOT / rel
            result = scanner.scan_file(path)
            assert not result.clean, f"scanner missed {rel}: {result}"
