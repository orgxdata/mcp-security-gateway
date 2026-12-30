"""
OIS Shared Execution Core v0.2 — Deliverable Contract & Completion Engine.
Addresses CORE-CHG-005.

Expands deliverable contracts beyond simple file existence checks:
  - Artifact types, counts, structure, required fields, identifier uniqueness,
    data types, controlled values, cross-file references, foreign-key integrity,
    conditional deliverables, required metadata, evidence requirements,
    completion dependencies, and human approval gates.
  - Declarative CrossFileRule execution via registered ValidatorRegistry validators.
  - Explicit failure taxonomy distinguishing:
      * MISSING_DELIVERABLE
      * STRUCTURALLY_INVALID
      * TECHNICALLY_INVALID
      * PROFESSIONALLY_INSUFFICIENT
      * UNVERIFIED_FACTUAL_CLAIMS
      * REQUIRES_HUMAN_APPROVAL
      * VALIDATOR_UNAVAILABLE
  - Never returns unconditional COMPLETE merely because files exist or when a
    required validator is missing/unavailable.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
import csv
import json
from pathlib import Path
from typing import Any

from .validation_utils import (
    validate_csv_integrity,
    validate_json_schema,
    validate_markdown_structure_and_substance,
    validate_referential_integrity,
)
from .validator_registry import ValidatorRegistry, ValidatorExecutionResult


class DefectCategory(str, Enum):
    MISSING_DELIVERABLE = "MISSING_DELIVERABLE"
    STRUCTURALLY_INVALID = "STRUCTURALLY_INVALID"
    TECHNICALLY_INVALID = "TECHNICALLY_INVALID"
    PROFESSIONALLY_INSUFFICIENT = "PROFESSIONALLY_INSUFFICIENT"
    UNVERIFIED_FACTUAL_CLAIMS = "UNVERIFIED_FACTUAL_CLAIMS"
    REQUIRES_HUMAN_APPROVAL = "REQUIRES_HUMAN_APPROVAL"
    VALIDATOR_UNAVAILABLE = "VALIDATOR_UNAVAILABLE"


class CompletionStatus(str, Enum):
    COMPLETE = "COMPLETE"
    COMPLETE_PENDING_HUMAN_APPROVAL = "COMPLETE_PENDING_HUMAN_APPROVAL"
    INCOMPLETE_MISSING_DELIVERABLES = "INCOMPLETE_MISSING_DELIVERABLES"
    FAILED_STRUCTURAL = "FAILED_STRUCTURAL"
    FAILED_TECHNICAL = "FAILED_TECHNICAL"
    FAILED_PROFESSIONAL_QUALITY = "FAILED_PROFESSIONAL_QUALITY"
    FAILED_UNVERIFIED_CLAIMS = "FAILED_UNVERIFIED_CLAIMS"
    BLOCKED_VALIDATOR_UNAVAILABLE = "BLOCKED_VALIDATOR_UNAVAILABLE"


@dataclass
class DeliverableSpec:
    filename: str
    format: str  # "markdown", "csv", "json", "text"
    role: str = ""
    min_bytes: int = 50
    min_count: int = 1
    required_sections: list[tuple[str, str]] = field(default_factory=list)
    required_columns: list[str] = field(default_factory=list)
    primary_key: str | None = None
    id_pattern: str | None = None
    type_rules: dict[str, str] = field(default_factory=dict)
    controlled_values: dict[str, list[str]] = field(default_factory=dict)
    foreign_keys: list[dict[str, str]] = field(default_factory=list)
    json_schema: dict[str, Any] | None = None
    min_rows: int = 0
    min_words: int = 0
    required_metadata_keys: list[str] = field(default_factory=list)
    evidence_requirements: dict[str, Any] = field(default_factory=dict)
    conditional_on: dict[str, Any] | None = None  # e.g. {"context_flag": "include_appendix", "equals": True}
    depends_on_deliverables: list[str] = field(default_factory=list)
    required_validators: list[dict[str, Any]] = field(default_factory=list)  # [{"validator_id": "...", "config": {...}}]
    requires_human_approval: bool = False
    validator_profile: str = "generic"


@dataclass
class CrossFileRule:
    rule_id: str
    rule_type: str  # "foreign_key", "id_set_equality", "registered_validator"
    source_file: str
    target_file: str
    source_column: str = ""
    target_column: str = ""
    allow_null: bool = False
    validator_id: str | None = None
    config: dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass
class DeliverableContract:
    contract_id: str
    task_id: str
    architecture_id: str
    objective: str
    deliverables: list[DeliverableSpec]
    cross_file_rules: list[dict[str, Any]] = field(default_factory=list)
    non_automatable_quality_dimensions: list[str] = field(default_factory=lambda: [
        "aesthetic_originality_and_craft",
        "strategic_and_conceptual_insight",
        "human_emotional_or_audience_resonance",
        "contextual_stakeholder_appropriateness",
    ])
    requires_human_approval: bool = False
    version: str = "0.2.0"

    def required_filenames(self, context: dict[str, Any] | None = None) -> list[str]:
        ctx = context or {}
        out = []
        for d in self.deliverables:
            if d.conditional_on:
                flag = d.conditional_on.get("context_flag")
                expected = d.conditional_on.get("equals", True)
                if ctx.get(flag) != expected:
                    continue
            out.append(d.filename)
        return out

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DeliverableContract":
        specs = []
        for d in data.get("deliverables", []):
            d_copy = dict(d)
            if "required_sections" in d_copy:
                d_copy["required_sections"] = [tuple(x) for x in d_copy["required_sections"]]
            specs.append(DeliverableSpec(**d_copy))
        return cls(
            contract_id=data["contract_id"],
            task_id=data["task_id"],
            architecture_id=data["architecture_id"],
            objective=data["objective"],
            deliverables=specs,
            cross_file_rules=data.get("cross_file_rules", []),
            non_automatable_quality_dimensions=data.get(
                "non_automatable_quality_dimensions",
                [
                    "aesthetic_originality_and_craft",
                    "strategic_and_conceptual_insight",
                    "human_emotional_or_audience_resonance",
                    "contextual_stakeholder_appropriateness",
                ],
            ),
            requires_human_approval=data.get("requires_human_approval", False),
            version=data.get("version", "0.2.0"),
        )

    @classmethod
    def load(cls, path: Path) -> "DeliverableContract":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")


def evaluate_manifest_completeness(
    contract: DeliverableContract,
    output_dir: Path,
    filename_overrides: dict[str, str] | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Backward-compatible manifest completeness hard gate (with conditional deliverable support)."""
    overrides = filename_overrides or {}
    active_names = set(contract.required_filenames(context))
    present = []
    missing = []
    undersized = []

    for spec in contract.deliverables:
        if spec.filename not in active_names:
            continue
        actual_name = overrides.get(spec.filename, spec.filename)
        fpath = output_dir / actual_name
        if not fpath.exists():
            missing.append({"expected": spec.filename, "resolved_path": str(fpath)})
            continue
        size = fpath.stat().st_size
        if size < spec.min_bytes:
            undersized.append({
                "expected": spec.filename,
                "actual_file": actual_name,
                "bytes": size,
                "min_bytes": spec.min_bytes,
            })
        else:
            present.append({
                "expected": spec.filename,
                "actual_file": actual_name,
                "bytes": size,
                "format": spec.format,
            })

    complete = (len(missing) == 0) and (len(undersized) == 0)
    return {
        "dimension": "manifest_completeness",
        "gate_type": "HARD_GATE",
        "status": "PASS" if complete else "FAIL_INCOMPLETE_DELIVERABLES",
        "manifest_complete": complete,
        "expected_count": len(active_names),
        "present_count": len(present),
        "present": present,
        "missing": missing,
        "undersized": undersized,
    }


class CompletionEngine:
    """
    Evaluates a DeliverableContract against an output directory using:
      1. Conditional manifest & cardinality completeness
      2. Format & structural validation (CSV/JSON Schema/Markdown)
      3. Declarative Cross-File Rules (FK joins, ID set consistency, registered validators)
      4. Registered per-deliverable validators (fails closed if any required validator is missing)
      5. Evidence/unverified-claim checks & human approval gate evaluation
    """

    def __init__(self, validator_registry: ValidatorRegistry | None = None):
        self.registry = validator_registry or ValidatorRegistry()

    def _load_csv_rows(self, path: Path) -> list[dict[str, Any]]:
        with open(path, encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))

    def evaluate(
        self,
        contract: DeliverableContract,
        output_dir: Path,
        context: dict[str, Any] | None = None,
        caller_id: str = "CORE",
        human_approvals: dict[str, bool] | None = None,
        unverified_claims: list[str] | None = None,
        professional_deficiencies: list[str] | None = None,
    ) -> dict[str, Any]:
        ctx = context or {}
        approvals = human_approvals or {}
        defects: dict[str, list[str]] = {c.value: [] for c in DefectCategory}
        validator_results: list[dict[str, Any]] = []
        cross_file_results: list[dict[str, Any]] = []

        # 1. Manifest completeness
        manifest = evaluate_manifest_completeness(contract, output_dir, context=ctx)
        for m in manifest["missing"]:
            defects[DefectCategory.MISSING_DELIVERABLE.value].append(f"Missing deliverable: {m['expected']}")
        for u in manifest["undersized"]:
            defects[DefectCategory.STRUCTURALLY_INVALID.value].append(
                f"Undersized deliverable {u['expected']}: {u['bytes']} < {u['min_bytes']} bytes"
            )

        active_names = set(contract.required_filenames(ctx))
        present_names = {p["expected"] for p in manifest["present"]}

        # 2. Per-deliverable structural, technical, dependency, metadata & registered validator checks
        for spec in contract.deliverables:
            if spec.filename not in active_names:
                continue
            fpath = output_dir / spec.filename

            # Completion dependencies
            for dep in spec.depends_on_deliverables:
                if dep not in present_names:
                    defects[DefectCategory.MISSING_DELIVERABLE.value].append(
                        f"Deliverable '{spec.filename}' depends on missing deliverable '{dep}'"
                    )

            if not fpath.exists():
                continue

            # Format-specific structural & technical checks
            if spec.format == "csv":
                csv_res = validate_csv_integrity(
                    csv_path=fpath,
                    required_columns=spec.required_columns,
                    primary_key=spec.primary_key,
                    min_rows=spec.min_rows,
                    type_rules=spec.type_rules,
                    controlled_values=spec.controlled_values,
                    id_pattern=spec.id_pattern,
                )
                if not csv_res["parseable"] or csv_res["missing_columns"]:
                    defects[DefectCategory.STRUCTURALLY_INVALID.value].extend(csv_res["failures"])
                elif not csv_res["valid"]:
                    defects[DefectCategory.TECHNICALLY_INVALID.value].extend(csv_res["failures"])

                # Inline foreign_keys on DeliverableSpec
                if csv_res["parseable"] and spec.foreign_keys:
                    child_rows = self._load_csv_rows(fpath)
                    for fk in spec.foreign_keys:
                        ref_file = output_dir / fk["ref_file"]
                        if not ref_file.exists():
                            defects[DefectCategory.MISSING_DELIVERABLE.value].append(
                                f"FK target file '{fk['ref_file']}' missing for {spec.filename}.{fk['column']}"
                            )
                            continue
                        parent_rows = self._load_csv_rows(ref_file)
                        fk_res = validate_referential_integrity(
                            child_rows=child_rows,
                            parent_rows=parent_rows,
                            fk_column=fk["column"],
                            pk_column=fk["ref_column"],
                            allow_null=fk.get("allow_null", False),
                            child_label=spec.filename,
                            parent_label=fk["ref_file"],
                        )
                        cross_file_results.append({
                            "rule": f"{spec.filename}.{fk['column']} -> {fk['ref_file']}.{fk['ref_column']}",
                            **fk_res,
                        })
                        if not fk_res["valid"]:
                            defects[DefectCategory.TECHNICALLY_INVALID.value].extend(fk_res["failures"])

            elif spec.format == "json":
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8"))
                except Exception as exc:
                    defects[DefectCategory.STRUCTURALLY_INVALID.value].append(
                        f"Invalid JSON in {spec.filename}: {exc}"
                    )
                    data = None
                if data is not None:
                    if spec.json_schema:
                        sch_res = validate_json_schema(data, spec.json_schema)
                        if not sch_res["valid"]:
                            defects[DefectCategory.STRUCTURALLY_INVALID.value].extend(
                                [f"{spec.filename}: {f}" for f in sch_res["failures"]]
                            )
                    if spec.required_metadata_keys and isinstance(data, dict):
                        missing_meta = [k for k in spec.required_metadata_keys if k not in data]
                        if missing_meta:
                            defects[DefectCategory.STRUCTURALLY_INVALID.value].append(
                                f"{spec.filename}: missing required metadata keys {missing_meta}"
                            )

            elif spec.format == "markdown":
                text = fpath.read_text(encoding="utf-8")
                if spec.required_sections or spec.min_words > 0:
                    md_res = validate_markdown_structure_and_substance(
                        text=text,
                        required_sections=spec.required_sections,
                        min_words=spec.min_words,
                        require_headings=bool(spec.required_sections),
                    )
                    defects[DefectCategory.STRUCTURALLY_INVALID.value].extend(
                        [f"{spec.filename}: {f}" for f in md_res["structural_failures"]]
                    )
                    defects[DefectCategory.PROFESSIONALLY_INSUFFICIENT.value].extend(
                        [f"{spec.filename}: {f}" for f in md_res["substantive_failures"]]
                    )

            # Registered validators attached to deliverable
            prior: dict[str, ValidatorExecutionResult] = {}
            for vreq in spec.required_validators:
                vid = vreq["validator_id"]
                vcfg = vreq.get("config", {})
                vres = self.registry.execute(
                    validator_id=vid,
                    artifact=fpath,
                    artifact_type=spec.format,
                    config=vcfg,
                    caller_id=caller_id,
                    prior_results=prior,
                )
                prior[vid] = vres
                validator_results.append(vres.to_dict())
                if vres.status == "MISSING_VALIDATOR":
                    defects[DefectCategory.VALIDATOR_UNAVAILABLE.value].extend(vres.failures)
                elif not vres.valid:
                    defects[DefectCategory.TECHNICALLY_INVALID.value].extend(vres.failures)

            if spec.requires_human_approval and not approvals.get(spec.filename, False):
                defects[DefectCategory.REQUIRES_HUMAN_APPROVAL.value].append(
                    f"Deliverable '{spec.filename}' requires explicit human approval."
                )

        # 3. Declarative Cross-File Rules
        for raw_rule in contract.cross_file_rules:
            rule_type = raw_rule.get("rule_type", "foreign_key")
            rule_id = raw_rule.get("rule_id", "CF-RULE")
            if rule_type == "foreign_key":
                src = output_dir / raw_rule["source_file"]
                tgt = output_dir / raw_rule["target_file"]
                if not src.exists() or not tgt.exists():
                    defects[DefectCategory.MISSING_DELIVERABLE.value].append(
                        f"Cross-file rule '{rule_id}' skipped due to missing file(s): {raw_rule['source_file']}, {raw_rule['target_file']}"
                    )
                    continue
                fk_res = validate_referential_integrity(
                    child_rows=self._load_csv_rows(src),
                    parent_rows=self._load_csv_rows(tgt),
                    fk_column=raw_rule["source_column"],
                    pk_column=raw_rule["target_column"],
                    allow_null=raw_rule.get("allow_null", False),
                    child_label=raw_rule["source_file"],
                    parent_label=raw_rule["target_file"],
                )
                cross_file_results.append({"rule_id": rule_id, "rule_type": rule_type, **fk_res})
                if not fk_res["valid"]:
                    defects[DefectCategory.TECHNICALLY_INVALID.value].extend(fk_res["failures"])

            elif rule_type == "id_set_equality":
                src = output_dir / raw_rule["source_file"]
                tgt = output_dir / raw_rule["target_file"]
                if not src.exists() or not tgt.exists():
                    defects[DefectCategory.MISSING_DELIVERABLE.value].append(
                        f"Cross-file rule '{rule_id}' missing file(s)"
                    )
                    continue
                s_ids = {(r.get(raw_rule["source_column"]) or "").strip() for r in self._load_csv_rows(src)}
                t_ids = {(r.get(raw_rule["target_column"]) or "").strip() for r in self._load_csv_rows(tgt)}
                diff_st = sorted(s_ids - t_ids)
                diff_ts = sorted(t_ids - s_ids)
                valid = (len(diff_st) == 0 and len(diff_ts) == 0)
                c_res = {"rule_id": rule_id, "rule_type": rule_type, "valid": valid, "only_in_source": diff_st, "only_in_target": diff_ts}
                cross_file_results.append(c_res)
                if not valid:
                    defects[DefectCategory.TECHNICALLY_INVALID.value].append(
                        f"Cross-file ID mismatch ({rule_id}): only_in_source={diff_st[:5]}, only_in_target={diff_ts[:5]}"
                    )

            elif rule_type == "registered_validator":
                vid = raw_rule.get("validator_id", "")
                vres = self.registry.execute(
                    validator_id=vid,
                    artifact=output_dir,
                    artifact_type="multi_file",
                    config=raw_rule.get("config", {}),
                    caller_id=caller_id,
                )
                validator_results.append(vres.to_dict())
                cross_file_results.append({"rule_id": rule_id, "rule_type": rule_type, "validator_id": vid, "valid": vres.valid, "status": vres.status})
                if vres.status == "MISSING_VALIDATOR":
                    defects[DefectCategory.VALIDATOR_UNAVAILABLE.value].extend(vres.failures)
                elif not vres.valid:
                    defects[DefectCategory.TECHNICALLY_INVALID.value].extend(vres.failures)

        # 4. External/layered claim & professional quality inputs + contract-level human approval
        if unverified_claims:
            defects[DefectCategory.UNVERIFIED_FACTUAL_CLAIMS.value].extend(unverified_claims)
        if professional_deficiencies:
            defects[DefectCategory.PROFESSIONALLY_INSUFFICIENT.value].extend(professional_deficiencies)
        if contract.requires_human_approval and not approvals.get(contract.contract_id, False):
            defects[DefectCategory.REQUIRES_HUMAN_APPROVAL.value].append(
                f"Contract '{contract.contract_id}' requires human approval prior to completion."
            )

        # 5. Determine strict overall completion status (fail-closed precedence)
        if defects[DefectCategory.VALIDATOR_UNAVAILABLE.value]:
            overall = CompletionStatus.BLOCKED_VALIDATOR_UNAVAILABLE.value
        elif defects[DefectCategory.MISSING_DELIVERABLE.value]:
            overall = CompletionStatus.INCOMPLETE_MISSING_DELIVERABLES.value
        elif defects[DefectCategory.STRUCTURALLY_INVALID.value]:
            overall = CompletionStatus.FAILED_STRUCTURAL.value
        elif defects[DefectCategory.TECHNICALLY_INVALID.value]:
            overall = CompletionStatus.FAILED_TECHNICAL.value
        elif defects[DefectCategory.UNVERIFIED_FACTUAL_CLAIMS.value]:
            overall = CompletionStatus.FAILED_UNVERIFIED_CLAIMS.value
        elif defects[DefectCategory.PROFESSIONALLY_INSUFFICIENT.value]:
            overall = CompletionStatus.FAILED_PROFESSIONAL_QUALITY.value
        elif defects[DefectCategory.REQUIRES_HUMAN_APPROVAL.value]:
            overall = CompletionStatus.COMPLETE_PENDING_HUMAN_APPROVAL.value
        else:
            overall = CompletionStatus.COMPLETE.value

        flat_failures = [
            f"[{cat}] {msg}"
            for cat, msgs in defects.items()
            for msg in msgs
        ]
        return {
            "contract_id": contract.contract_id,
            "task_id": contract.task_id,
            "overall_status": overall,
            "unconditional_complete": overall == CompletionStatus.COMPLETE.value,
            "manifest": manifest,
            "defects_by_category": defects,
            "failures": flat_failures,
            "cross_file_results": cross_file_results,
            "validator_results": validator_results,
            "non_automatable_quality_dimensions": contract.non_automatable_quality_dimensions,
        }
