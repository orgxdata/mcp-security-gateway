"""
OIS Shared Execution Core v0.2 — Operational Instrumentation & Execution Receipts.
Addresses Section 19.

Strictly separates:
  - infrastructure_measured: byte sizes, elapsed ms, validation counts, correction passes,
    computational ops, artifact hashes collected directly by the execution core.
  - provider_reported_usage: optional dict populated ONLY from actual AI provider API
    telemetry (null/unavailable otherwise; never fabricated from local heuristics).
  - Automatically scrubs secret-like patterns before persisting receipts.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import time
from typing import Any

from .security_broker import redact_secrets


@dataclass
class ExecutionReceipt:
    assignment_id: str
    execution_id: str
    core_version: str = "0.2.0-candidate"
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    completed_at: str | None = None
    elapsed_ms: float = 0.0
    selected_capabilities: list[str] = field(default_factory=list)
    selected_modules: list[str] = field(default_factory=list)
    compiled_instruction_bytes: int = 0
    compiled_instruction_estimated_tokens: int = 0
    retrieved_context_bytes: int = 0
    retrieved_context_estimated_tokens: int = 0
    computational_operations: list[dict[str, Any]] = field(default_factory=list)
    validation_results: list[dict[str, Any]] = field(default_factory=list)
    correction_passes: int = 0
    artifact_versions: list[dict[str, Any]] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    human_decisions: list[dict[str, Any]] = field(default_factory=list)
    provider_reported_usage: dict[str, Any] | None = None
    telemetry_boundary_note: str = (
        "Infrastructure telemetry measures local payloads and operations only; "
        "MCP/local execution does NOT expose hidden AI provider reasoning or unprovided model token usage."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ExecutionInstrumentation:
    """Collects structured, secret-scrubbed execution telemetry for an assignment run."""

    def __init__(self, assignment_id: str, execution_id: str):
        self._t0 = time.perf_counter()
        self.receipt = ExecutionReceipt(assignment_id=assignment_id, execution_id=execution_id)

    def record_selection(self, capabilities: list[str], modules: list[str]) -> None:
        self.receipt.selected_capabilities = list(capabilities)
        self.receipt.selected_modules = list(modules)

    def record_compiled_instructions(self, text: str) -> None:
        self.receipt.compiled_instruction_bytes = len(text.encode("utf-8"))
        self.receipt.compiled_instruction_estimated_tokens = math.ceil(len(text) / 4)

    def record_retrieved_context(self, text: str) -> None:
        self.receipt.retrieved_context_bytes += len(text.encode("utf-8"))
        self.receipt.retrieved_context_estimated_tokens += math.ceil(len(text) / 4)

    def record_computational_op(self, name: str, status: str, details: dict[str, Any] | None = None) -> None:
        self.receipt.computational_operations.append({
            "operation": name,
            "status": status,
            "details": details or {},
        })

    def record_validation(self, validator_id: str, status: str, valid: bool) -> None:
        self.receipt.validation_results.append({
            "validator_id": validator_id,
            "status": status,
            "valid": valid,
        })

    def record_artifact_version(self, logical_name: str, pass_number: int, sha256: str, size_bytes: int) -> None:
        self.receipt.artifact_versions.append({
            "logical_name": logical_name,
            "pass_number": pass_number,
            "sha256": sha256,
            "size_bytes": size_bytes,
        })

    def record_human_decision(self, actor_id: str, decision: str, rationale: str) -> None:
        self.receipt.human_decisions.append({
            "actor_id": actor_id,
            "decision": decision,
            "rationale": redact_secrets(rationale),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })

    def record_failure(self, message: str) -> None:
        self.receipt.failures.append(redact_secrets(message))

    def record_provider_usage(self, provider: str, prompt_tokens: int, completion_tokens: int) -> None:
        self.receipt.provider_reported_usage = {
            "provider": provider,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "source": "PROVIDER_REPORTED",
        }

    def finalize(self, out_path: Path | None = None) -> ExecutionReceipt:
        self.receipt.elapsed_ms = round((time.perf_counter() - self._t0) * 1000.0, 2)
        self.receipt.completed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            serialized = redact_secrets(json.dumps(self.receipt.to_dict(), indent=2))
            out_path.write_text(serialized, encoding="utf-8")
        return self.receipt
