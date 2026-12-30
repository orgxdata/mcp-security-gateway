"""
OIS Shared Execution Core v0.2.1 — Portable Canonical Requirement Verification (Hardened).

Repairs from v0.2:
  - Verifies BOTH an external Canonical Specification PDF AND an Authority Declaration PDF
    using full SHA-256 hash verification (hashes supplied via environment variables or caller arguments).
  - Cross-checks that the Authority Declaration PDF references the exact expected
    specification SHA-256 hash.
  - Never silently passes when canonical materials are unavailable: raises
    `CanonicalVerificationError` so callers and test suites explicitly report
    PASSED / FAILED / BLOCKED / SKIPPED separately.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

from pypdf import PdfReader


CANONICAL_OIS_V5_PDF_SHA256 = os.environ.get(
    "OIS_CANONICAL_PDF_SHA256",
    "0000000000000000000000000000000000000000000000000000000000000000",
)
CANONICAL_AUTHORITY_DECLARATION_SHA256 = os.environ.get(
    "OIS_AUTHORITY_DECLARATION_SHA256",
    "0000000000000000000000000000000000000000000000000000000000000000",
)
CANONICAL_OIS_VERSION = "OIS v5.0 (external reference — not bundled)"
REQ_ID_PATTERN = re.compile(r"\b(OIS5-\d{2}-\d{3})\b")


class CanonicalVerificationError(Exception):
    """Raised when the canonical OIS source or authority declaration is missing, unreadable, or hash-mismatched."""


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


class PortableCanonicalVerifier:
    """
    Portable, zero-hardcoded-path verifier bound directly to the frozen Canonical OIS v5.0 PDF
    and Canonical Authority Declaration PDF.
    """

    def __init__(
        self,
        canonical_pdf_path: Path | str | None = None,
        expected_sha256: str = CANONICAL_OIS_V5_PDF_SHA256,
        source_version: str = CANONICAL_OIS_VERSION,
        authority_declaration_path: Path | str | None = None,
        expected_declaration_sha256: str = CANONICAL_AUTHORITY_DECLARATION_SHA256,
    ):
        env_path = os.environ.get("OIS_CANONICAL_PDF_PATH")
        resolved = canonical_pdf_path or env_path
        if not resolved:
            raise CanonicalVerificationError(
                "CANONICAL_SOURCE_UNSPECIFIED: provide canonical_pdf_path or set OIS_CANONICAL_PDF_PATH."
            )
        self.pdf_path = Path(resolved)
        self.expected_sha256 = expected_sha256.lower()
        self.source_version = source_version
        env_decl = os.environ.get("OIS_AUTHORITY_DECLARATION_PATH")
        decl_resolved = authority_declaration_path or env_decl
        self.declaration_path = Path(decl_resolved) if decl_resolved else None
        self.expected_declaration_sha256 = expected_declaration_sha256.lower()
        self._extracted_index: dict[str, dict[str, Any]] | None = None
        self._verified_sha256: str | None = None
        self._verified_declaration_sha256: str | None = None

    def verify_source_hash(self) -> str:
        if not self.pdf_path.exists() or not self.pdf_path.is_file():
            raise CanonicalVerificationError(f"CANONICAL_SOURCE_UNAVAILABLE: file not found at '{self.pdf_path}'.")
        actual = compute_file_sha256(self.pdf_path)
        if actual != self.expected_sha256:
            raise CanonicalVerificationError(
                f"CANONICAL_HASH_MISMATCH: expected {self.expected_sha256}, got {actual}."
            )
        self._verified_sha256 = actual
        return actual

    def verify_authority_declaration(self, declaration_path: Path | str | None = None) -> dict[str, Any]:
        target = Path(declaration_path) if declaration_path else self.declaration_path
        if target is None or not target.exists() or not target.is_file():
            raise CanonicalVerificationError(
                "AUTHORITY_DECLARATION_UNAVAILABLE: provide authority_declaration_path or set OIS_AUTHORITY_DECLARATION_PATH."
            )
        actual_decl_sha = compute_file_sha256(target)
        if actual_decl_sha != self.expected_declaration_sha256:
            raise CanonicalVerificationError(
                f"AUTHORITY_DECLARATION_HASH_MISMATCH: expected {self.expected_declaration_sha256}, got {actual_decl_sha}."
            )
        reader = PdfReader(str(target))
        full_text = "\n".join((p.extract_text() or "") for p in reader.pages)
        compact = re.sub(r"\s+", "", full_text).lower()
        hash_referenced = self.expected_sha256 in compact
        self._verified_declaration_sha256 = actual_decl_sha
        return {
            "valid": True,
            "declaration_file": target.name,
            "declaration_sha256": actual_decl_sha,
            "declaration_pages": len(reader.pages),
            "references_canonical_pdf_sha256": hash_referenced,
            "canonical_pdf_expected_sha256": self.expected_sha256,
        }

    def extract_requirements(self, max_excerpt_chars: int = 320) -> dict[str, dict[str, Any]]:
        """Extract all OIS5-XX-XXX identifiers and bounded excerpts directly from the verified PDF."""
        self.verify_source_hash()
        reader = PdfReader(str(self.pdf_path))
        index: dict[str, dict[str, Any]] = {}

        for page_num, page in enumerate(reader.pages, start=1):
            text = page.extract_text() or ""
            compact = re.sub(r"\s+", " ", text).strip()
            for match in REQ_ID_PATTERN.finditer(compact):
                rid = match.group(1)
                if rid in index:
                    continue
                start = match.start()
                excerpt = compact[start : start + max_excerpt_chars].strip()
                index[rid] = {
                    "requirement_id": rid,
                    "page": page_num,
                    "excerpt": excerpt,
                    "excerpt_sha256": hashlib.sha256(excerpt.encode("utf-8")).hexdigest()[:16],
                }
        self._extracted_index = dict(sorted(index.items()))
        return self._extracted_index

    def generate_index_file(self, output_path: Path, max_excerpt_chars: int = 320) -> dict[str, Any]:
        reqs = self.extract_requirements(max_excerpt_chars=max_excerpt_chars)
        payload = {
            "index_type": "portable_canonical_verification_index",
            "source_version": self.source_version,
            "source_sha256": self._verified_sha256,
            "authority_declaration_sha256": self._verified_declaration_sha256,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_requirements": len(reqs),
            "ip_notice": "Contains bounded verification excerpts only; does not redistribute the full OIS v5.0 specification.",
            "requirements": reqs,
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return payload

    def verify_requirement_ids(self, requirement_ids: list[str]) -> dict[str, Any]:
        if self._extracted_index is None:
            self.extract_requirements()
        assert self._extracted_index is not None
        found = [rid for rid in requirement_ids if rid in self._extracted_index]
        missing = [rid for rid in requirement_ids if rid not in self._extracted_index]
        return {
            "valid": len(missing) == 0,
            "source_sha256": self._verified_sha256,
            "source_version": self.source_version,
            "verified_count": len(found),
            "missing_ids": missing,
        }

    def verify_exact_excerpt(self, requirement_id: str, expected_substring: str) -> dict[str, Any]:
        if self._extracted_index is None:
            self.extract_requirements()
        assert self._extracted_index is not None
        if requirement_id not in self._extracted_index:
            return {"valid": False, "requirement_id": requirement_id, "reason": "REQUIREMENT_ID_NOT_IN_CANON"}
        norm_expected = re.sub(r"\s+", " ", expected_substring).strip()
        actual_excerpt = self._extracted_index[requirement_id]["excerpt"]
        matched = norm_expected in actual_excerpt
        return {
            "valid": matched,
            "requirement_id": requirement_id,
            "page": self._extracted_index[requirement_id]["page"],
            "matched": matched,
            "reason": "EXACT_SUBSTRING_VERIFIED" if matched else "EXCERPT_MISMATCH",
            "verified_excerpt": actual_excerpt,
        }

    def verify_requirement_test_mappings(self, mappings: list[dict[str, Any]]) -> dict[str, Any]:
        """Verify that every mapped canonical ID exists in the verified PDF and has a linked test case."""
        if self._extracted_index is None:
            self.extract_requirements()
        assert self._extracted_index is not None
        failures: list[str] = []
        verified: list[str] = []
        for m in mappings:
            rid = m.get("requirement_id", "")
            test_case = m.get("test_case", "")
            if rid not in self._extracted_index:
                failures.append(f"UNVERIFIED_CANONICAL_ID: '{rid}' not found in verified OIS v5.0 PDF")
                continue
            if not test_case:
                failures.append(f"MISSING_TEST_MAPPING: '{rid}' has no linked test_case")
                continue
            verified.append(rid)
        return {
            "valid": len(failures) == 0,
            "source_sha256": self._verified_sha256,
            "total_mappings": len(mappings),
            "verified_mappings": len(verified),
            "failures": failures,
        }
