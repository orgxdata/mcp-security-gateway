"""
OIS Shared Execution Core v0.2 — General-Purpose Declarative Validator Registry.
Addresses CORE-CHG-001.

Design Principles:
  - Declarative metadata (ValidatorSpec) with stable IDs, semantic versions,
    applicability conditions, required artifact types, JSON Schema Draft 2020-12
    config_schema and output_schema, severity, evidence requirements,
    correction eligibility, dependencies, and explicit failure states.
  - Zero dynamic code execution from module frontmatter or untrusted strings:
    callables must be registered explicitly by authorized architecture adapters
    or core maintainers through trusted registration scopes.
  - Strict runtime enforcement of:
      * Duplicate ID rejection
      * Trust & caller authorization checks (registration + execution)
      * Artifact type compatibility
      * Config schema validation prior to execution
      * Dependency & conflict checking
      * Exception containment into structured EXECUTION_ERROR states
      * Output schema validation (rejects malformed validator outputs)
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Callable
import re

from .validation_utils import validate_json_schema, validate_graph_acyclicity


VALID_SEVERITIES = {"HARD_GATE", "ERROR", "WARNING", "ADVISORY"}
VALID_TRUST_TIERS = {"CORE_TRUSTED", "REGISTERED_ADAPTER", "UNTRUSTED"}
VALID_FAILURE_STATES = {
    "PASS",
    "FAIL",
    "MISSING_VALIDATOR",
    "INVALID_CONFIG",
    "INCOMPATIBLE_ARTIFACT",
    "UNAUTHORIZED_EXECUTION",
    "DEPENDENCY_FAILED",
    "CONFLICTING_REQUIREMENTS",
    "EXECUTION_ERROR",
    "INVALID_OUTPUT",
}

DEFAULT_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["valid", "failures"],
    "properties": {
        "valid": {"type": "boolean"},
        "failures": {"type": "array", "items": {"type": "string"}},
    },
    "additionalProperties": True,
}


class ValidatorRegistrationError(Exception):
    """Raised when validator registration violates schema, uniqueness, or trust rules."""


class ValidatorAuthorizationError(Exception):
    """Raised when an untrusted or unauthorized caller attempts registration or execution."""


@dataclass(frozen=True)
class ValidatorSpec:
    validator_id: str
    version: str
    description: str
    architecture_scope: str  # "CORE", "CKA", "DKA", etc.
    required_artifact_types: tuple[str, ...]  # e.g. ("csv",), ("markdown",), ("json",), ("multi_file",)
    required_inputs: tuple[str, ...] = ()
    applicability_conditions: dict[str, Any] = field(default_factory=dict)
    config_schema: dict[str, Any] = field(default_factory=lambda: {"type": "object"})
    output_schema: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_OUTPUT_SCHEMA))
    severity: str = "ERROR"
    evidence_requirements: tuple[str, ...] = ()
    correction_eligible: bool = False
    dependencies: tuple[str, ...] = ()
    conflicts_with: tuple[str, ...] = ()
    failure_states: tuple[str, ...] = ("FAIL", "EXECUTION_ERROR", "INVALID_OUTPUT")
    trust_tier: str = "REGISTERED_ADAPTER"
    allowed_callers: tuple[str, ...] = ("*",)  # "*" or explicit architecture/actor IDs

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in (
            "required_artifact_types",
            "required_inputs",
            "evidence_requirements",
            "dependencies",
            "conflicts_with",
            "failure_states",
            "allowed_callers",
        ):
            d[k] = list(d[k])
        return d


@dataclass
class ValidatorExecutionResult:
    validator_id: str
    validator_version: str
    status: str  # One of VALID_FAILURE_STATES
    valid: bool
    severity: str
    correction_eligible: bool
    artifact_type: str
    failures: list[str] = field(default_factory=list)
    output: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ValidatorRegistry:
    """
    Declarative, authorization-aware registry for deterministic validators.
    Never dynamically imports or executes code strings supplied by modules.
    """

    ID_PATTERN = re.compile(r"^[A-Z][A-Z0-9_-]{2,63}$")
    SEMVER_PATTERN = re.compile(r"^\d+\.\d+\.\d+(?:-[a-zA-Z0-9._-]+)?$")

    def __init__(self, authorized_registrars: set[str] | None = None):
        self._specs: dict[str, ValidatorSpec] = {}
        self._callables: dict[str, Callable[..., dict[str, Any]]] = {}
        self._authorized_registrars: set[str] = (
            set(authorized_registrars)
            if authorized_registrars is not None
            else {"CORE", "CKA", "DKA"}
        )

    def authorize_registrar(self, registrar_id: str) -> None:
        self._authorized_registrars.add(registrar_id)

    def register(
        self,
        spec: ValidatorSpec,
        fn: Callable[..., dict[str, Any]],
        registrar_id: str = "CORE",
    ) -> None:
        # 1. Trust & authorization check
        if spec.trust_tier == "UNTRUSTED":
            raise ValidatorAuthorizationError(
                f"UNTRUSTED_VALIDATOR_REJECTED: validator '{spec.validator_id}' has trust_tier='UNTRUSTED'."
            )
        if registrar_id not in self._authorized_registrars:
            raise ValidatorAuthorizationError(
                f"UNAUTHORIZED_REGISTRAR: '{registrar_id}' is not authorized to register validators."
            )
        if spec.trust_tier == "CORE_TRUSTED" and registrar_id != "CORE":
            raise ValidatorAuthorizationError(
                f"PRIVILEGE_ESCALATION_REJECTED: registrar '{registrar_id}' cannot register CORE_TRUSTED validator."
            )

        # 2. Callable verification (reject string/code objects — no dynamic eval/exec)
        if not callable(fn) or isinstance(fn, (str, bytes)):
            raise ValidatorRegistrationError(
                f"INVALID_CALLABLE: validator '{spec.validator_id}' must supply an explicit Python callable, not dynamic code."
            )

        # 3. Declarative metadata validation
        if not self.ID_PATTERN.match(spec.validator_id):
            raise ValidatorRegistrationError(f"INVALID_VALIDATOR_ID: '{spec.validator_id}' fails pattern.")
        if not self.SEMVER_PATTERN.match(spec.version):
            raise ValidatorRegistrationError(f"INVALID_VERSION: '{spec.version}' must be semver.")
        if spec.severity not in VALID_SEVERITIES:
            raise ValidatorRegistrationError(f"INVALID_SEVERITY: '{spec.severity}' not in {sorted(VALID_SEVERITIES)}.")
        if spec.trust_tier not in VALID_TRUST_TIERS:
            raise ValidatorRegistrationError(f"INVALID_TRUST_TIER: '{spec.trust_tier}'.")
        if not spec.required_artifact_types:
            raise ValidatorRegistrationError(f"MISSING_ARTIFACT_TYPES: '{spec.validator_id}' must declare required_artifact_types.")

        # 4. Duplicate ID check
        if spec.validator_id in self._specs:
            raise ValidatorRegistrationError(
                f"DUPLICATE_VALIDATOR_ID: '{spec.validator_id}' is already registered."
            )

        # 5. Validate config_schema and output_schema themselves are valid Draft 2020-12 schemas
        for label, sch in (("config_schema", spec.config_schema), ("output_schema", spec.output_schema)):
            chk = validate_json_schema({}, sch)
            if chk.get("schema_error"):
                raise ValidatorRegistrationError(
                    f"INVALID_{label.upper()}: {spec.validator_id} -> {chk['failures']}"
                )

        self._specs[spec.validator_id] = spec
        self._callables[spec.validator_id] = fn

    def has(self, validator_id: str) -> bool:
        return validator_id in self._specs

    def get_spec(self, validator_id: str) -> ValidatorSpec | None:
        return self._specs.get(validator_id)

    def list_specs(self, architecture_scope: str | None = None) -> list[dict[str, Any]]:
        specs = self._specs.values()
        if architecture_scope is not None:
            specs = [s for s in specs if s.architecture_scope == architecture_scope]
        return [s.to_dict() for s in sorted(specs, key=lambda x: x.validator_id)]

    def check_plan_conflicts_and_dependencies(self, validator_ids: list[str]) -> dict[str, Any]:
        """Detect missing validators, conflicting requirements, and dependency cycles."""
        missing = [vid for vid in validator_ids if vid not in self._specs]
        conflicts: list[tuple[str, str]] = []
        id_set = set(validator_ids)
        edges: list[tuple[str, str]] = []

        for vid in validator_ids:
            spec = self._specs.get(vid)
            if spec is None:
                continue
            for c in spec.conflicts_with:
                if c in id_set:
                    pair = tuple(sorted((vid, c)))
                    if pair not in conflicts:
                        conflicts.append(pair)
            for dep in spec.dependencies:
                if dep not in self._specs:
                    if dep not in missing:
                        missing.append(dep)
                else:
                    edges.append((vid, dep))

        dag = validate_graph_acyclicity(edges) if edges else {"valid": True, "failures": []}
        failures = []
        if missing:
            failures.append(f"MISSING_VALIDATORS: {sorted(set(missing))}")
        if conflicts:
            failures.append(f"CONFLICTING_VALIDATORS: {conflicts}")
        if not dag["valid"]:
            failures.extend(dag["failures"])
        return {
            "valid": len(failures) == 0,
            "missing": sorted(set(missing)),
            "conflicts": conflicts,
            "dependency_dag_valid": dag["valid"],
            "failures": failures,
        }

    def execute(
        self,
        validator_id: str,
        artifact: Any,
        artifact_type: str,
        config: dict[str, Any] | None = None,
        caller_id: str = "CORE",
        prior_results: dict[str, ValidatorExecutionResult] | None = None,
    ) -> ValidatorExecutionResult:
        cfg = config if config is not None else {}

        # 1. Missing validator
        spec = self._specs.get(validator_id)
        if spec is None:
            return ValidatorExecutionResult(
                validator_id=validator_id,
                validator_version="0.0.0",
                status="MISSING_VALIDATOR",
                valid=False,
                severity="HARD_GATE",
                correction_eligible=False,
                artifact_type=artifact_type,
                failures=[f"MISSING_VALIDATOR: '{validator_id}' is not registered."],
            )

        # 2. Caller authorization
        if "*" not in spec.allowed_callers and caller_id not in spec.allowed_callers:
            return ValidatorExecutionResult(
                validator_id=spec.validator_id,
                validator_version=spec.version,
                status="UNAUTHORIZED_EXECUTION",
                valid=False,
                severity=spec.severity,
                correction_eligible=False,
                artifact_type=artifact_type,
                failures=[f"UNAUTHORIZED_EXECUTION: caller '{caller_id}' is not in allowed_callers {list(spec.allowed_callers)}."],
            )

        # 3. Artifact type compatibility
        if artifact_type not in spec.required_artifact_types and "any" not in spec.required_artifact_types:
            return ValidatorExecutionResult(
                validator_id=spec.validator_id,
                validator_version=spec.version,
                status="INCOMPATIBLE_ARTIFACT",
                valid=False,
                severity=spec.severity,
                correction_eligible=False,
                artifact_type=artifact_type,
                failures=[
                    f"INCOMPATIBLE_ARTIFACT: '{artifact_type}' not in required_artifact_types {list(spec.required_artifact_types)}."
                ],
            )

        # 4. Dependency satisfaction check
        if spec.dependencies:
            pr = prior_results or {}
            failed_deps = [
                dep for dep in spec.dependencies
                if dep not in pr or not pr[dep].valid
            ]
            if failed_deps:
                return ValidatorExecutionResult(
                    validator_id=spec.validator_id,
                    validator_version=spec.version,
                    status="DEPENDENCY_FAILED",
                    valid=False,
                    severity=spec.severity,
                    correction_eligible=False,
                    artifact_type=artifact_type,
                    failures=[f"DEPENDENCY_FAILED: unmet validator dependencies {failed_deps}."],
                )

        # 5. Config schema validation
        cfg_chk = validate_json_schema(cfg, spec.config_schema)
        if not cfg_chk["valid"]:
            return ValidatorExecutionResult(
                validator_id=spec.validator_id,
                validator_version=spec.version,
                status="INVALID_CONFIG",
                valid=False,
                severity=spec.severity,
                correction_eligible=False,
                artifact_type=artifact_type,
                failures=[f"INVALID_CONFIG: {f}" for f in cfg_chk["failures"]],
            )

        # 6. Execute deterministic callable safely
        fn = self._callables[validator_id]
        try:
            raw_out = fn(artifact, cfg)
        except Exception as exc:
            return ValidatorExecutionResult(
                validator_id=spec.validator_id,
                validator_version=spec.version,
                status="EXECUTION_ERROR",
                valid=False,
                severity=spec.severity,
                correction_eligible=False,
                artifact_type=artifact_type,
                failures=[f"EXECUTION_ERROR in {spec.validator_id}: {type(exc).__name__}: {exc}"],
            )

        # 7. Output schema validation
        if not isinstance(raw_out, dict):
            return ValidatorExecutionResult(
                validator_id=spec.validator_id,
                validator_version=spec.version,
                status="INVALID_OUTPUT",
                valid=False,
                severity=spec.severity,
                correction_eligible=False,
                artifact_type=artifact_type,
                failures=[f"INVALID_OUTPUT: validator returned {type(raw_out).__name__}, expected dict."],
            )
        out_chk = validate_json_schema(raw_out, spec.output_schema)
        if not out_chk["valid"]:
            return ValidatorExecutionResult(
                validator_id=spec.validator_id,
                validator_version=spec.version,
                status="INVALID_OUTPUT",
                valid=False,
                severity=spec.severity,
                correction_eligible=False,
                artifact_type=artifact_type,
                failures=[f"INVALID_OUTPUT: {f}" for f in out_chk["failures"]],
                output=raw_out,
            )

        passed = bool(raw_out["valid"])
        return ValidatorExecutionResult(
            validator_id=spec.validator_id,
            validator_version=spec.version,
            status="PASS" if passed else "FAIL",
            valid=passed,
            severity=spec.severity,
            correction_eligible=spec.correction_eligible,
            artifact_type=artifact_type,
            failures=list(raw_out.get("failures", [])),
            output=raw_out,
        )
