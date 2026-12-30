"""
OIS Shared Execution Core v0.2 — Layered Source Fidelity & Evidence Architecture.
Addresses Section 15 & GAP-P2-004.

Strictly separates:
  - Layer 1 (Deterministic): source identity, version, local availability, location,
    citation integrity, evidence classification tags, exact excerpt substring verification
    against locally available sources, contradiction registration, uncertainty flags.
  - Layer 2 (Semantic / Model-Assisted Interface): pluggable SemanticEvaluator hook
    (explicitly NOT treated as authoritative without independent verification).
  - Layer 3 (Human Expert Review): required for unverified, contradictory, or
    high-stakes claims whose sources are paywalled or require professional judgment.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Callable


VALID_EVIDENCE_CLASSES = {
    "OBSERVED",
    "HUMAN-REPORTED",
    "SYSTEM-ASSESSMENT",
    "DESIGN-HYPOTHESIS",
    "UNVERIFIED",
}


@dataclass(frozen=True)
class EvidenceSource:
    source_id: str
    title: str
    version: str
    location: str  # URL or local file path
    available_locally: bool = False
    local_path: str | None = None
    excerpt_permitted: bool = True
    sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ClaimMapping:
    claim_id: str
    claim_text: str
    source_ids: list[str]
    evidence_class: str  # One of VALID_EVIDENCE_CLASSES
    quoted_excerpt: str | None = None
    uncertainty_note: str | None = None
    contradicted_by_source_ids: list[str] = field(default_factory=list)
    human_expert_verified: bool = False
    human_reviewer_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class LayeredEvidenceEvaluator:
    """
    Evaluates claim-to-source mappings across deterministic checks, optional
    semantic evaluator hooks, and explicit human-expert verification requirements.
    """

    def __init__(
        self,
        sources: list[EvidenceSource],
        semantic_evaluator: Callable[[ClaimMapping, EvidenceSource], dict[str, Any]] | None = None,
    ):
        self.sources: dict[str, EvidenceSource] = {s.source_id: s for s in sources}
        self.semantic_evaluator = semantic_evaluator

    def evaluate_claim(self, claim: ClaimMapping) -> dict[str, Any]:
        det_failures: list[str] = []
        warnings: list[str] = []
        needs_human_review = False
        excerpt_verified = False

        if claim.evidence_class not in VALID_EVIDENCE_CLASSES:
            det_failures.append(f"INVALID_EVIDENCE_CLASS: '{claim.evidence_class}'")

        if not claim.source_ids and claim.evidence_class == "OBSERVED":
            det_failures.append("OBSERVED_CLAIM_MISSING_SOURCE_ID")

        missing_sources = [sid for sid in claim.source_ids if sid not in self.sources]
        if missing_sources:
            det_failures.append(f"UNKNOWN_SOURCE_IDS: {missing_sources}")

        # Deterministic excerpt verification against locally available source text
        if claim.quoted_excerpt and not missing_sources:
            for sid in claim.source_ids:
                src = self.sources[sid]
                if not src.excerpt_permitted:
                    det_failures.append(f"EXCERPT_NOT_PERMITTED_FOR_SOURCE: {sid}")
                    continue
                if src.available_locally and src.local_path:
                    p = Path(src.local_path)
                    if p.exists():
                        body = p.read_text(encoding="utf-8", errors="replace")
                        if claim.quoted_excerpt in body:
                            excerpt_verified = True
                        else:
                            det_failures.append(f"EXCERPT_NOT_FOUND_IN_SOURCE: {sid}")
                    else:
                        warnings.append(f"LOCAL_SOURCE_FILE_UNAVAILABLE: {src.local_path}")
                        needs_human_review = True
                else:
                    warnings.append(f"SOURCE_NOT_LOCALLY_AVAILABLE_FOR_EXCERPT_CHECK: {sid}")
                    needs_human_review = True

        # Contradictory evidence & uncertainty checks
        if claim.contradicted_by_source_ids:
            warnings.append(f"CONTRADICTORY_EVIDENCE_PRESENT: {claim.contradicted_by_source_ids}")
            needs_human_review = True
        if claim.uncertainty_note:
            warnings.append(f"UNCERTAINTY_RECORDED: {claim.uncertainty_note}")

        # Optional Layer 2 semantic evaluation (explicitly non-authoritative alone)
        semantic_result: dict[str, Any] | None = None
        if self.semantic_evaluator and claim.source_ids and not missing_sources:
            primary_src = self.sources[claim.source_ids[0]]
            semantic_result = self.semantic_evaluator(claim, primary_src)
            semantic_result["authoritative_without_human_verification"] = False

        # Determine layered disposition
        if det_failures:
            disposition = "FAILED_DETERMINISTIC_EVIDENCE_CHECK"
        elif claim.human_expert_verified:
            disposition = "VERIFIED_WITH_HUMAN_EXPERT_SIGN_OFF"
        elif needs_human_review or claim.evidence_class in ("UNVERIFIED", "DESIGN-HYPOTHESIS"):
            disposition = "REQUIRES_HUMAN_EXPERT_VERIFICATION"
        elif excerpt_verified:
            disposition = "DETERMINISTIC_EXCERPT_MATCH_SEMANTIC_UNVERIFIED"
        else:
            disposition = "STRUCTURALLY_CITED_SEMANTIC_UNVERIFIED"

        return {
            "claim_id": claim.claim_id,
            "evidence_class": claim.evidence_class,
            "disposition": disposition,
            "deterministic_valid": len(det_failures) == 0,
            "excerpt_verified": excerpt_verified,
            "human_expert_verified": claim.human_expert_verified,
            "deterministic_failures": det_failures,
            "warnings": warnings,
            "semantic_evaluation": semantic_result,
        }

    def evaluate_all(self, claims: list[ClaimMapping]) -> dict[str, Any]:
        results = [self.evaluate_claim(c) for c in claims]
        failed = [r for r in results if not r["deterministic_valid"]]
        needs_human = [r for r in results if r["disposition"] == "REQUIRES_HUMAN_EXPERT_VERIFICATION"]
        return {
            "total_claims": len(results),
            "deterministic_failures_count": len(failed),
            "requires_human_expert_review_count": len(needs_human),
            "claims": results,
        }
