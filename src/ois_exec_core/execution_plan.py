"""
OIS Shared Execution Core v0.2 — Machine-Readable Execution Plan Representation
and Bounded Local Reference Plan Runner.
Addresses Section 13.

Explicitly separates the declarative ExecutionPlan specification from the
BoundedLocalPlanRunner. Generating or running a synthetic plan does NOT
constitute autonomous production orchestration.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
import json
from pathlib import Path
from typing import Any, Callable

from .validation_utils import validate_graph_acyclicity, validate_json_schema


EXECUTION_PLAN_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "plan_id",
        "objective",
        "applicable_capabilities",
        "stages",
        "completion_conditions",
        "correction_limit",
    ],
    "properties": {
        "plan_id": {"type": "string", "minLength": 3},
        "objective": {"type": "string", "minLength": 5},
        "inputs": {"type": "array"},
        "applicable_capabilities": {"type": "array", "items": {"type": "string"}},
        "required_knowledge": {"type": "array", "items": {"type": "string"}},
        "stages": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["stage_id", "name", "kind", "execution_pattern"],
                "properties": {
                    "stage_id": {"type": "string"},
                    "name": {"type": "string"},
                    "kind": {"enum": ["COMPUTATIONAL", "AI_ASSISTED", "HUMAN_REQUIRED", "VALIDATION"]},
                    "execution_pattern": {"enum": ["SEQUENTIAL", "PARALLEL", "CONDITIONAL", "ITERATIVE"]},
                    "depends_on": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        "authority_requirements": {"type": "array", "items": {"type": "string"}},
        "validation_requirements": {"type": "array", "items": {"type": "string"}},
        "error_handling": {"type": "object"},
        "correction_limit": {"type": "integer", "minimum": 0, "maximum": 5},
        "completion_conditions": {"type": "array", "items": {"type": "string"}, "minItems": 1},
    },
}


@dataclass
class ExecutionStage:
    stage_id: str
    name: str
    kind: str  # "COMPUTATIONAL", "AI_ASSISTED", "HUMAN_REQUIRED", "VALIDATION"
    execution_pattern: str = "SEQUENTIAL"  # "SEQUENTIAL", "PARALLEL", "CONDITIONAL", "ITERATIVE"
    depends_on: list[str] = field(default_factory=list)
    operation_ref: str = ""
    condition_flag: str | None = None
    max_iterations: int = 1
    inputs: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutionPlan:
    plan_id: str
    objective: str
    inputs: list[str]
    applicable_capabilities: list[str]
    required_knowledge: list[str]
    stages: list[ExecutionStage]
    deliverable_contract_id: str | None = None
    authority_requirements: list[str] = field(default_factory=list)
    validation_requirements: list[str] = field(default_factory=list)
    error_handling: dict[str, Any] = field(default_factory=lambda: {"on_failure": "HALT_AND_PRESERVE_SNAPSHOT"})
    correction_limit: int = 2
    completion_conditions: list[str] = field(default_factory=lambda: ["ALL_REQUIRED_VALIDATORS_PASS", "NO_MISSING_DELIVERABLES"])

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d

    def validate(self) -> dict[str, Any]:
        sch = validate_json_schema(self.to_dict(), EXECUTION_PLAN_SCHEMA)
        stage_ids = {s.stage_id for s in self.stages}
        edges: list[tuple[str, str]] = []
        missing_deps: list[str] = []
        for s in self.stages:
            for dep in s.depends_on:
                if dep not in stage_ids:
                    missing_deps.append(f"{s.stage_id} -> {dep}")
                else:
                    edges.append((s.stage_id, dep))
        dag = validate_graph_acyclicity(edges) if edges else {"valid": True, "failures": []}
        failures = list(sch["failures"]) + [f"MISSING_STAGE_DEP: {m}" for m in missing_deps] + list(dag["failures"])
        return {
            "valid": len(failures) == 0,
            "schema_valid": sch["valid"],
            "dag_valid": dag["valid"],
            "failures": failures,
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")


class BoundedLocalPlanRunner:
    """
    Bounded local demonstration runner strictly separated from ExecutionPlan.
    Executes registered deterministic computational stages, invokes explicit
    synthetic stubs for AI_ASSISTED stages, and pauses at HUMAN_REQUIRED gates.
    """

    def __init__(
        self,
        computational_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] | None = None,
        ai_stage_stub: Callable[[ExecutionStage, dict[str, Any]], dict[str, Any]] | None = None,
    ):
        self.comp_handlers = computational_handlers or {}
        self.ai_stage_stub = ai_stage_stub

    def run(
        self,
        plan: ExecutionPlan,
        context: dict[str, Any] | None = None,
        human_approvals: dict[str, bool] | None = None,
    ) -> dict[str, Any]:
        val = plan.validate()
        if not val["valid"]:
            return {"plan_id": plan.plan_id, "status": "INVALID_PLAN", "validation": val, "stage_results": []}

        ctx = dict(context or {})
        approvals = human_approvals or {}
        completed: set[str] = set()
        stage_results: list[dict[str, Any]] = []

        for stage in plan.stages:
            unmet = [d for d in stage.depends_on if d not in completed]
            if unmet:
                stage_results.append({
                    "stage_id": stage.stage_id,
                    "status": "SKIPPED_UNMET_DEPENDENCIES",
                    "unmet_dependencies": unmet,
                })
                return {
                    "plan_id": plan.plan_id,
                    "status": "HALTED_DEPENDENCY_BLOCKED",
                    "autonomous_orchestration_claimed": False,
                    "stage_results": stage_results,
                }

            if stage.execution_pattern == "CONDITIONAL" and stage.condition_flag:
                if not ctx.get(stage.condition_flag, False):
                    completed.add(stage.stage_id)
                    stage_results.append({
                        "stage_id": stage.stage_id,
                        "status": "SKIPPED_CONDITION_FALSE",
                        "condition_flag": stage.condition_flag,
                    })
                    continue

            if stage.kind == "HUMAN_REQUIRED":
                if not approvals.get(stage.stage_id, False):
                    stage_results.append({
                        "stage_id": stage.stage_id,
                        "status": "AWAITING_HUMAN_APPROVAL",
                    })
                    return {
                        "plan_id": plan.plan_id,
                        "status": "PAUSED_AWAITING_HUMAN_APPROVAL",
                        "autonomous_orchestration_claimed": False,
                        "stage_results": stage_results,
                    }
                completed.add(stage.stage_id)
                stage_results.append({"stage_id": stage.stage_id, "status": "HUMAN_APPROVED"})
                continue

            if stage.kind in ("COMPUTATIONAL", "VALIDATION"):
                handler = self.comp_handlers.get(stage.operation_ref)
                if handler is None:
                    stage_results.append({
                        "stage_id": stage.stage_id,
                        "status": "FAILED_MISSING_HANDLER",
                        "operation_ref": stage.operation_ref,
                    })
                    return {
                        "plan_id": plan.plan_id,
                        "status": "FAILED_STAGE",
                        "autonomous_orchestration_claimed": False,
                        "stage_results": stage_results,
                    }
                out = handler(ctx)
                ctx[stage.stage_id] = out
                completed.add(stage.stage_id)
                stage_results.append({"stage_id": stage.stage_id, "status": "COMPLETED", "output": out})
            elif stage.kind == "AI_ASSISTED":
                if self.ai_stage_stub is not None:
                    out = self.ai_stage_stub(stage, ctx)
                else:
                    out = {"mode": "SYNTHETIC_STUB_NO_LIVE_MODEL", "stage_id": stage.stage_id}
                ctx[stage.stage_id] = out
                completed.add(stage.stage_id)
                stage_results.append({"stage_id": stage.stage_id, "status": "COMPLETED_SYNTHETIC_STUB", "output": out})

        return {
            "plan_id": plan.plan_id,
            "status": "COMPLETED_LOCAL_DEMO",
            "autonomous_orchestration_claimed": False,
            "stage_results": stage_results,
        }
