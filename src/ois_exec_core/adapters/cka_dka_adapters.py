"""
OIS Shared Execution Core v0.2 — CKA & DKA Compatibility Adapters.
Addresses Section 20.

Wraps frozen CKA Phase V and DKA Phase I modules and representative domain
validators into ois_exec_core v0.2's MultiArchitectureRegistry and
ValidatorRegistry WITHOUT modifying a single file in CKA Phase V, DKA Phase I,
or ois_exec_core v0.1.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from ..registry import FunctionalArchitectureDescriptor, MultiArchitectureRegistry
from ..validation_utils import (
    validate_csv_integrity,
    validate_markdown_structure_and_substance,
    validate_wcag_contrast,
)
from ..validator_registry import ValidatorRegistry, ValidatorSpec


# ---------------------------------------------------------------------------
# Architecture Descriptors (preserving CKA & DKA taxonomies and prefixes)
# ---------------------------------------------------------------------------

def build_cka_descriptor(modules_dir: Path, schema_path: Path | None = None) -> FunctionalArchitectureDescriptor:
    return FunctionalArchitectureDescriptor(
        architecture_id="CKA",
        display_name="Creative Knowledge Architecture (CKA Phase V Frozen Pilot)",
        module_id_prefix="CKA-",
        mode_field_name="creative_modes",
        medium_field_name="mediums",
        valid_modes=["artistic", "commercial", "functional", "experimental", "specification_driven"],
        schema_path=schema_path,
        modules_dir=modules_dir,
    )


def build_dka_descriptor(modules_dir: Path, schema_path: Path | None = None) -> FunctionalArchitectureDescriptor:
    return FunctionalArchitectureDescriptor(
        architecture_id="DKA",
        display_name="Data & Knowledge Architecture (DKA Phase I Frozen Pilot)",
        module_id_prefix="DKA-MOD-",
        mode_field_name="modes",
        medium_field_name="mediums",
        valid_modes=[
            "architecture_design",
            "data_engineering",
            "entity_reconciliation",
            "taxonomy_knowledge",
            "data_governance",
            "research_synthesis",
        ],
        schema_path=schema_path,
        modules_dir=modules_dir,
    )


# ---------------------------------------------------------------------------
# Representative CKA Domain Validators (registered via ValidatorRegistry)
# ---------------------------------------------------------------------------

def _cka_wcag_validator(artifact: Path, config: dict[str, Any]) -> dict[str, Any]:
    text = artifact.read_text(encoding="utf-8") if isinstance(artifact, Path) else str(artifact)
    min_ratio = float(config.get("min_ratio", 4.5))
    return validate_wcag_contrast(text, min_ratio=min_ratio)


def _cka_markdown_spec_validator(artifact: Path, config: dict[str, Any]) -> dict[str, Any]:
    text = artifact.read_text(encoding="utf-8") if isinstance(artifact, Path) else str(artifact)
    req_secs = [tuple(x) for x in config.get("required_sections", [])]
    min_words = int(config.get("min_words", 50))
    banned = list(config.get("banned_terms", []))
    res = validate_markdown_structure_and_substance(
        text=text,
        required_sections=req_secs,
        banned_terms=banned,
        min_words=min_words,
    )
    failures = res["structural_failures"] + res["substantive_failures"] + res["specification_failures"]
    return {"valid": len(failures) == 0, "failures": failures, "word_count": res["word_count"], "heading_count": res["heading_count"]}


def register_cka_validators(registry: ValidatorRegistry) -> None:
    registry.authorize_registrar("CKA")
    registry.register(
        ValidatorSpec(
            validator_id="CKA-VAL-WCAG",
            version="0.2.0",
            description="CKA visual accessibility validator checking W3C WCAG 2.2 luminance contrast on declared hex color pairings.",
            architecture_scope="CKA",
            required_artifact_types=("markdown", "text"),
            config_schema={
                "type": "object",
                "properties": {"min_ratio": {"type": "number", "minimum": 1.0, "maximum": 21.0}},
                "additionalProperties": False,
            },
            severity="ERROR",
            correction_eligible=True,
            trust_tier="REGISTERED_ADAPTER",
        ),
        _cka_wcag_validator,
        registrar_id="CKA",
    )
    registry.register(
        ValidatorSpec(
            validator_id="CKA-VAL-MD-SPEC",
            version="0.2.0",
            description="CKA creative specification Markdown structure, section, word-floor, and banned-cliche validator.",
            architecture_scope="CKA",
            required_artifact_types=("markdown",),
            config_schema={
                "type": "object",
                "properties": {
                    "required_sections": {"type": "array"},
                    "min_words": {"type": "integer", "minimum": 0},
                    "banned_terms": {"type": "array", "items": {"type": "string"}},
                },
                "additionalProperties": False,
            },
            severity="ERROR",
            correction_eligible=True,
            trust_tier="REGISTERED_ADAPTER",
        ),
        _cka_markdown_spec_validator,
        registrar_id="CKA",
    )


# ---------------------------------------------------------------------------
# Representative DKA Domain Validators (registered via ValidatorRegistry)
# ---------------------------------------------------------------------------

def _dka_exact_duplicate_validator(artifact: Path, config: dict[str, Any]) -> dict[str, Any]:
    key_cols = list(config.get("key_columns", []))
    with open(artifact, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    seen: dict[tuple[str, ...], list[int]] = {}
    for idx, r in enumerate(rows, start=2):
        k = tuple(" ".join((r.get(c) or "").strip().upper().split()) for c in key_cols)
        seen.setdefault(k, []).append(idx)
    dups = [{"key": list(k), "rows": idxs} for k, idxs in seen.items() if len(idxs) > 1]
    failures = [f"Exact duplicate key {d['key']} at rows {d['rows']}" for d in dups]
    return {"valid": len(dups) == 0, "failures": failures, "duplicate_group_count": len(dups)}


def _dka_csv_schema_validator(artifact: Path, config: dict[str, Any]) -> dict[str, Any]:
    return validate_csv_integrity(
        csv_path=artifact,
        required_columns=list(config.get("required_columns", [])),
        primary_key=config.get("primary_key"),
        min_rows=int(config.get("min_rows", 1)),
        type_rules=config.get("type_rules"),
        controlled_values=config.get("controlled_values"),
    )


def register_dka_validators(registry: ValidatorRegistry) -> None:
    registry.authorize_registrar("DKA")
    registry.register(
        ValidatorSpec(
            validator_id="DKA-VAL-08-EXACT-DUP",
            version="0.2.0",
            description="DKA deterministic normalized exact-duplicate detector (never auto-merges).",
            architecture_scope="DKA",
            required_artifact_types=("csv",),
            config_schema={
                "type": "object",
                "required": ["key_columns"],
                "properties": {"key_columns": {"type": "array", "items": {"type": "string"}, "minItems": 1}},
                "additionalProperties": False,
            },
            severity="ERROR",
            correction_eligible=False,
            trust_tier="REGISTERED_ADAPTER",
        ),
        _dka_exact_duplicate_validator,
        registrar_id="DKA",
    )
    registry.register(
        ValidatorSpec(
            validator_id="DKA-VAL-02-CSV-INTEGRITY",
            version="0.2.0",
            description="DKA CSV schema, primary-key uniqueness, type, and controlled-value validator.",
            architecture_scope="DKA",
            required_artifact_types=("csv",),
            config_schema={
                "type": "object",
                "required": ["required_columns"],
                "properties": {
                    "required_columns": {"type": "array", "items": {"type": "string"}},
                    "primary_key": {"type": ["string", "null"]},
                    "min_rows": {"type": "integer", "minimum": 0},
                    "type_rules": {"type": "object"},
                    "controlled_values": {"type": "object"},
                },
                "additionalProperties": False,
            },
            severity="HARD_GATE",
            correction_eligible=True,
            trust_tier="REGISTERED_ADAPTER",
        ),
        _dka_csv_schema_validator,
        registrar_id="DKA",
    )


def build_federated_cka_dka_registry(
    cka_modules_dir: Path,
    dka_modules_dir: Path,
    dka_schema_path: Path | None = None,
) -> tuple[MultiArchitectureRegistry, list[str]]:
    fed = MultiArchitectureRegistry()
    errs_cka = fed.register_architecture(build_cka_descriptor(cka_modules_dir), strict_schema=False)
    errs_dka = fed.register_architecture(build_dka_descriptor(dka_modules_dir, schema_path=dka_schema_path), strict_schema=True)
    return fed, errs_cka + errs_dka
