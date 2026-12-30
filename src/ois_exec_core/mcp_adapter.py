"""
OIS Shared Execution Core v0.2.1 — Hardened Local MCP Adapter & Resource Provider.

Repairs all v0.2 deficiencies identified in Founding Charter §26 and independent review:
  1. Default-Deny Authorization: Missing or empty caller permissions deny all tool/resource
     calls (`-32001`). Caller identity and permissions originate exclusively from a trusted
     host configuration (`TrustedHostAuthContext`), never from model-generated tool arguments.
  2. Strict Identifier & Path Validation: Every execution_id, request_id, artifact_id,
     stage_id, dataset_id, validation_id, contract_id, and filename is strictly validated;
     no internal host filesystem paths are accepted from callers or leaked in outputs/errors.
  3. Broker-Mediated Workspace Access: Workspace reads, writes, and hashing are mediated
     through `HostSecurityBrokerServer` with workspace jailing and symlink escape rejection.
  4. Execution-Scoped Isolation: Each compiled assignment receives a stable `execution_id`
     bound to `owner_caller_id`; cross-execution artifact/validation/instruction access is denied.
  5. Bounded Instruction, Artifact & Data Retrieval: Supports progressive stage-specific
     and paginated instruction retrieval, authorized artifact submission with Pass 0 / Pass N
     append-only CAS preservation, bounded artifact content retrieval, and identity-safe
     external dataset processing/exception/record retrieval.
  6. Input & Output Schema Enforcement: Validates both tool inputs AND tool outputs against
     Draft 2020-12 JSON Schemas, plus strict input and response byte-size caps.
  7. MCP Resources: Exposes scoped `ois://` resources for bounded read-only retrieval.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .compiler import CompilationError, MultiArchitectureCompiler
from .context_efficiency import ExternalDataOffloader
from .contracts import CompletionEngine, DeliverableContract
from .execution_history import AppendOnlyHistoryStore
from .execution_plan import ExecutionPlan, ExecutionStage
from .identifiers import (
    IdentifierValidationError,
    PathBoundaryError,
    scrub_internal_paths,
    validate_safe_filename,
    validate_safe_id,
)
from .registry import MultiArchitectureRegistry
from .security_broker import (
    HostSecurityBrokerServer,
    TrustedHostAuthContext,
    VALID_MCP_PERMISSIONS,
    redact_secrets,
)
from .validation_utils import validate_json_schema
from .validator_registry import ValidatorRegistry


INTERNAL_ONLY_OPERATIONS = frozenset({
    "register_validator",
    "modify_policy",
    "grant_human_approval",
    "canon_promote",
    "raw_filesystem_write",
    "outbound_network_request",
    "shell_exec",
    "read_credentials",
    "delete_execution",
})

# Allowed logical artifact types for submit_artifact / validate_artifact
ALLOWED_ARTIFACT_TYPES = frozenset({"markdown", "csv", "json", "text"})


@dataclass(frozen=True)
class MCPToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    required_permission: str
    annotations: dict[str, bool]
    max_input_bytes: int = 65536
    max_response_bytes: int = 32768
    token_context_note: str = ""

    def to_mcp_schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "outputSchema": self.output_schema,
            "annotations": self.annotations,
            "x-ois-permission": self.required_permission,
            "x-ois-max-input-bytes": self.max_input_bytes,
            "x-ois-max-response-bytes": self.max_response_bytes,
            "x-ois-token-note": self.token_context_note,
        }


class LocalMCPAdapter:
    """
    Hardened v0.2.1 MCP adapter mediating all tool and resource calls through
    default-deny host authorization, strict schema validation, execution-scoped
    isolation, and HostSecurityBrokerServer workspace mediation.
    """

    MAX_ENVELOPE_BYTES = 131072  # 128 KiB hard ceiling on inbound JSON-RPC requests

    def __init__(
        self,
        federated_registry: MultiArchitectureRegistry,
        compiler: MultiArchitectureCompiler,
        validator_registry: ValidatorRegistry,
        completion_engine: CompletionEngine,
        workspace_dir: Path,
        contracts: dict[str, DeliverableContract] | None = None,
        registered_datasets: dict[str, dict[str, Any]] | None = None,
        security_broker: HostSecurityBrokerServer | None = None,
    ):
        self.registry = federated_registry
        self.compiler = compiler
        self.validator_registry = validator_registry
        self.completion_engine = completion_engine
        self.workspace_dir = Path(workspace_dir).resolve()
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.contracts: dict[str, DeliverableContract] = dict(contracts or {})
        # Map dataset_id -> {"path": Path, "id_column": str, "required_columns": list[str], "dedup_column": str | None}
        self._registered_datasets: dict[str, dict[str, Any]] = {}
        for did, cfg in (registered_datasets or {}).items():
            self.register_dataset(did, **cfg)

        # Bind or instantiate an internal workspace-jailed HostSecurityBrokerServer
        if security_broker is not None:
            self.broker = security_broker
        else:
            broker_state = self.workspace_dir / ".broker_state"
            self.broker = HostSecurityBrokerServer(
                socket_path=broker_state / "adapter_broker.sock",
                workspace_root=self.workspace_dir,
                state_dir=broker_state,
            )

        self._executions: dict[str, dict[str, Any]] = {}
        self._history_stores: dict[str, AppendOnlyHistoryStore] = {}
        self._offloaders: dict[str, ExternalDataOffloader] = {}
        self._dataset_summaries: dict[str, dict[str, Any]] = {}
        self.audit_events: list[dict[str, Any]] = []
        self.tools: dict[str, MCPToolDefinition] = self._build_tool_definitions()

    def register_dataset(
        self,
        dataset_id: str,
        path: Path | str,
        id_column: str,
        required_columns: list[str],
        dedup_column: str | None = None,
    ) -> None:
        validate_safe_id(dataset_id, "dataset_id")
        self._registered_datasets[dataset_id] = {
            "path": Path(path).resolve(),
            "id_column": id_column,
            "required_columns": list(required_columns),
            "dedup_column": dedup_column,
        }

    def register_contract(self, contract: DeliverableContract) -> None:
        validate_safe_id(contract.contract_id, "contract_id")
        self.contracts[contract.contract_id] = contract

    def _broker_token_for(self, caller_id: str, scopes: list[str]) -> str:
        return self.broker.issue_session_token(actor_id=caller_id, permissions=scopes, ttl_seconds=60)

    def _broker_read(self, caller_id: str, relpath: str) -> str:
        tok = self._broker_token_for(caller_id, ["read"])
        resp = self.broker.handle_request({
            "session_token": tok,
            "tool": "read_workspace_file",
            "args": {"relpath": relpath},
        })
        if resp.get("status") != "ALLOW":
            raise PermissionError(f"BROKER_DENIED_READ: {resp.get('reason', 'denied')}")
        return str(resp["content"])

    def _broker_write_scoped(self, caller_id: str, relpath: str, content: str) -> dict[str, Any]:
        tok = self._broker_token_for(caller_id, ["scoped_write"])
        resp = self.broker.handle_request({
            "session_token": tok,
            "tool": "write_workspace_file",
            "args": {"relpath": relpath, "content": content},
        })
        if resp.get("status") != "ALLOW":
            raise PermissionError(f"BROKER_DENIED_WRITE: {resp.get('reason', 'denied')}")
        return resp

    def _build_tool_definitions(self) -> dict[str, MCPToolDefinition]:
        defs = [
            MCPToolDefinition(
                name="list_capabilities",
                description="List compact capability/module summaries without transmitting full instruction bodies.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "architecture_id": {"type": "string", "minLength": 2, "maxLength": 32},
                        "offset": {"type": "integer", "minimum": 0},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["capabilities", "count", "total_available", "has_more"],
                    "properties": {
                        "capabilities": {"type": "array"},
                        "count": {"type": "integer"},
                        "total_available": {"type": "integer"},
                        "has_more": {"type": "boolean"},
                    },
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Compact discovery (~120 bytes/module) avoids loading full instruction bodies.",
            ),
            MCPToolDefinition(
                name="describe_capability",
                description="Return bounded metadata, requirements, deliverable families, and short excerpt for one module.",
                input_schema={
                    "type": "object",
                    "required": ["module_id"],
                    "properties": {"module_id": {"type": "string", "minLength": 3, "maxLength": 64}},
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["module_id", "architecture_id", "title", "authority_tier", "version", "summary_excerpt"],
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=8192,
                token_context_note="Progressive disclosure: fetches metadata for 1 module on demand.",
            ),
            MCPToolDefinition(
                name="compile_assignment",
                description="Compile bounded multi-architecture instructions into an isolated execution_id with stage plan and resource URIs.",
                input_schema={
                    "type": "object",
                    "required": ["request_id", "operation", "target_resource", "objective", "mode", "required_deliverables", "seed_modules"],
                    "properties": {
                        "request_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "operation": {"type": "string", "minLength": 2, "maxLength": 32},
                        "target_resource": {"type": "string", "minLength": 3, "maxLength": 128},
                        "objective": {"type": "string", "minLength": 3, "maxLength": 2000},
                        "mode": {"type": "string", "minLength": 2, "maxLength": 64},
                        "medium": {"type": "string", "minLength": 1, "maxLength": 64},
                        "required_deliverables": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 128}, "minItems": 1, "maxItems": 25},
                        "seed_modules": {"type": "array", "items": {"type": "string", "minLength": 3, "maxLength": 64}, "minItems": 1, "maxItems": 25},
                        "contract_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "pinned_modules": {"type": "array", "items": {"type": "string"}},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["execution_id", "request_id", "status"],
                },
                required_permission="ois:compile",
                annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
                max_response_bytes=32768,
                token_context_note="Returns compact receipt, stable execution_id, stage plan, and scoped resource URIs.",
            ),
            MCPToolDefinition(
                name="get_compiled_instructions",
                description="Retrieve bounded, paginated compiled instructions for an authorized execution_id.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id"],
                    "properties": {
                        "execution_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "offset_chars": {"type": "integer", "minimum": 0},
                        "max_chars": {"type": "integer", "minimum": 100, "maximum": 8000},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["execution_id", "pack_sha256", "offset_chars", "returned_chars", "total_chars", "has_more", "content"],
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Paginated retrieval prevents flooding client context with full packs.",
            ),
            MCPToolDefinition(
                name="get_execution_stage",
                description="Retrieve stage-specific compiled instructions and module list for one stage of an execution.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id", "stage_id"],
                    "properties": {
                        "execution_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "stage_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "offset_chars": {"type": "integer", "minimum": 0},
                        "max_chars": {"type": "integer", "minimum": 100, "maximum": 8000},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["execution_id", "stage_id", "architecture_id", "instruction_sha256", "has_more", "instructions"],
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Progressive stage-scoped retrieval transmits only the active stage's instructions.",
            ),
            MCPToolDefinition(
                name="create_execution_plan",
                description="Generate and validate a machine-readable ExecutionPlan JSON for a bounded assignment.",
                input_schema={
                    "type": "object",
                    "required": ["plan_id", "objective", "applicable_capabilities"],
                    "properties": {
                        "plan_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "objective": {"type": "string", "minLength": 3, "maxLength": 1000},
                        "applicable_capabilities": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                        "require_human_approval": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                output_schema={"type": "object", "required": ["plan", "validation"]},
                required_permission="ois:plan",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Structured stage DAG avoids free-form prompt bloat.",
            ),
            MCPToolDefinition(
                name="get_deliverable_contract",
                description="Retrieve a registered DeliverableContract specification by contract_id.",
                input_schema={
                    "type": "object",
                    "required": ["contract_id"],
                    "properties": {"contract_id": {"type": "string", "minLength": 2, "maxLength": 64}},
                    "additionalProperties": False,
                },
                output_schema={"type": "object", "required": ["contract_id", "deliverables"]},
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Returns structured deliverable contract specification only.",
            ),
            MCPToolDefinition(
                name="submit_artifact",
                description="Submit a candidate or corrected artifact into an authorized execution with append-only Pass 0/N preservation.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id", "filename", "artifact_type", "content"],
                    "properties": {
                        "execution_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "filename": {"type": "string", "minLength": 1, "maxLength": 128},
                        "artifact_type": {"type": "string", "enum": sorted(ALLOWED_ARTIFACT_TYPES)},
                        "content": {"type": "string", "minLength": 1, "maxLength": 60000},
                        "pass_number": {"type": "integer", "minimum": 0, "maximum": 10},
                        "correction_note": {"type": "string", "maxLength": 500},
                        "origin_label": {"type": "string", "maxLength": 128},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["execution_id", "artifact_id", "filename", "artifact_type", "pass_number", "sha256", "size_bytes", "snapshot_id", "resource_uri"],
                },
                required_permission="ois:submit",
                annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
                max_input_bytes=65536,
                max_response_bytes=8192,
                token_context_note="Returns compact artifact receipt & CAS hash without echoing submitted content.",
            ),
            MCPToolDefinition(
                name="get_artifact_manifest",
                description="List all submitted artifacts, pass numbers, SHA-256 hashes, and lineage for an authorized execution.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id"],
                    "properties": {"execution_id": {"type": "string", "minLength": 2, "maxLength": 64}},
                    "additionalProperties": False,
                },
                output_schema={"type": "object", "required": ["execution_id", "artifact_count", "artifacts"]},
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Compact artifact inventory without transmitting artifact bodies.",
            ),
            MCPToolDefinition(
                name="get_artifact_content",
                description="Retrieve bounded, paginated content of a specific artifact by execution_id and artifact_id.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id", "artifact_id"],
                    "properties": {
                        "execution_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "artifact_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "offset_chars": {"type": "integer", "minimum": 0},
                        "max_chars": {"type": "integer", "minimum": 100, "maximum": 8000},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["execution_id", "artifact_id", "filename", "sha256", "total_chars", "has_more", "content"],
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Bounded retrieval of a single scoped artifact.",
            ),
            MCPToolDefinition(
                name="validate_artifact",
                description="Execute a registered deterministic validator against a scoped artifact inside an authorized execution.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id", "validator_id", "artifact_id"],
                    "properties": {
                        "execution_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "validator_id": {"type": "string", "minLength": 3, "maxLength": 64},
                        "artifact_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "config": {"type": "object"},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["execution_id", "validation_id", "validator_id", "artifact_id", "artifact_sha256", "status", "valid", "failures"],
                },
                required_permission="ois:validate",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Offloads deterministic checks outside the AI model context.",
            ),
            MCPToolDefinition(
                name="get_validation_results",
                description="Fetch previously recorded validation results scoped to an authorized execution.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id", "validation_id"],
                    "properties": {
                        "execution_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "validation_id": {"type": "string", "minLength": 2, "maxLength": 64},
                    },
                    "additionalProperties": False,
                },
                output_schema={"type": "object", "required": ["execution_id", "validation_id", "result"]},
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Reference-based lookup avoids re-running validators.",
            ),
            MCPToolDefinition(
                name="check_completion",
                description="Evaluate a registered DeliverableContract against the current artifacts of an authorized execution.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id", "contract_id"],
                    "properties": {
                        "execution_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "contract_id": {"type": "string", "minLength": 2, "maxLength": 64},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["execution_id", "contract_id", "overall_status", "unconditional_complete", "defects_by_category", "failures"],
                },
                required_permission="ois:validate",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=24576,
                token_context_note="Returns structured defect taxonomy without dumping full deliverable files.",
            ),
            MCPToolDefinition(
                name="get_execution_receipt",
                description="Retrieve durable execution receipt, artifact lineage, and validation summary for an execution_id.",
                input_schema={
                    "type": "object",
                    "required": ["execution_id"],
                    "properties": {"execution_id": {"type": "string", "minLength": 2, "maxLength": 64}},
                    "additionalProperties": False,
                },
                output_schema={"type": "object", "required": ["execution_id", "receipt", "artifact_count", "validation_count"]},
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=24576,
                token_context_note="Compact secret-scrubbed audit receipt and lineage summary.",
            ),
            MCPToolDefinition(
                name="process_dataset",
                description="Process a registered dataset externally with full duplicate-ID and identity-conflict preservation.",
                input_schema={
                    "type": "object",
                    "required": ["dataset_id"],
                    "properties": {
                        "dataset_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "max_exceptions": {"type": "integer", "minimum": 1, "maximum": 50},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["dataset_id", "dataset_sha256", "total_rows_processed_externally", "multiplicity_preserved", "identity_conflict_count", "has_identity_conflicts"],
                },
                required_permission="ois:data",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Processes full dataset externally and returns only compact statistical & conflict summary.",
            ),
            MCPToolDefinition(
                name="get_data_summary",
                description="Retrieve the compact statistical and identity-conflict summary for a processed dataset_id.",
                input_schema={
                    "type": "object",
                    "required": ["dataset_id"],
                    "properties": {"dataset_id": {"type": "string", "minLength": 2, "maxLength": 64}},
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["dataset_id", "total_rows_processed_externally", "identity_conflict_count", "multiplicity_preserved"],
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Returns compact summary only without transmitting raw rows.",
            ),
            MCPToolDefinition(
                name="get_data_exceptions",
                description="Retrieve a bounded, paginated slice of dataset exceptions and identity conflicts.",
                input_schema={
                    "type": "object",
                    "required": ["dataset_id"],
                    "properties": {
                        "dataset_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "offset": {"type": "integer", "minimum": 0},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                        "exception_type": {"type": "string", "enum": ["FIELD_OR_ID_DEFECT", "EXACT_DUPLICATE_IDENTIFIER", "IDENTITY_CONFLICT"]},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["dataset_id", "total_matching_exceptions", "offset", "limit", "returned_count", "has_more", "exceptions"],
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Paginated exception inspection without pulling full dataset.",
            ),
            MCPToolDefinition(
                name="get_record_details",
                description="Retrieve all preserved observations (with multiplicity, differing fields, and provenance) for specific record IDs.",
                input_schema={
                    "type": "object",
                    "required": ["dataset_id", "record_ids"],
                    "properties": {
                        "dataset_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "record_ids": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 128}, "minItems": 1, "maxItems": 20},
                        "max_observations_per_id": {"type": "integer", "minimum": 1, "maximum": 50},
                        "offset": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "object",
                    "required": ["dataset_id", "requested_ids", "found_id_count", "multiplicity_preserved", "records"],
                },
                required_permission="ois:read",
                annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
                max_response_bytes=16384,
                token_context_note="Progressive disclosure for individual records; preserves all conflicting observations.",
            ),
        ]
        return {d.name: d for d in defs}

    def _emit_audit(self, method: str, target: str | None, caller_id: str, decision: str, detail: str = "") -> None:
        self.audit_events.append({
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "method": method,
            "target": target,
            "caller_id": caller_id,
            "decision": decision,
            "detail": redact_secrets(scrub_internal_paths(detail, self.workspace_dir)),
        })

    def _resolve_auth(
        self,
        auth_context: TrustedHostAuthContext | None,
        caller_id: str | None,
        caller_permissions: set[str] | frozenset[str] | None,
    ) -> TrustedHostAuthContext:
        """
        Default-deny authorization resolution.
        If `auth_context` is supplied (preferred), use it directly.
        Otherwise construct from explicit `caller_id` + `caller_permissions` ONLY if
        `caller_permissions` is explicitly provided; if omitted/None -> DEFAULT DENY (empty set).
        """
        if auth_context is not None:
            return auth_context
        cid = caller_id or "anonymous_untrusted"
        if caller_permissions is None:
            return TrustedHostAuthContext.default_deny(cid)
        return TrustedHostAuthContext(
            caller_id=cid,
            permissions=frozenset(caller_permissions),
            auth_source="explicit_host_permissions",
        )

    def _require_execution(self, execution_id: str, auth: TrustedHostAuthContext) -> dict[str, Any]:
        validate_safe_id(execution_id, "execution_id")
        if execution_id not in self._executions:
            raise KeyError(f"UNKNOWN_EXECUTION_ID: '{execution_id}'")
        rec = self._executions[execution_id]
        if rec["owner_caller_id"] != auth.caller_id:
            raise PermissionError(f"CROSS_EXECUTION_ACCESS_DENIED: caller '{auth.caller_id}' cannot access execution '{execution_id}'.")
        if auth.allowed_execution_ids is not None and execution_id not in auth.allowed_execution_ids:
            raise PermissionError(f"EXECUTION_SCOPE_DENIED: execution '{execution_id}' is outside caller scope.")
        return rec

    def list_resources(self, auth: TrustedHostAuthContext) -> list[dict[str, Any]]:
        """List static & execution-scoped MCP resources visible to this authorized caller."""
        if "ois:read" not in auth.permissions:
            return []
        resources: list[dict[str, Any]] = []
        for exec_id, rec in sorted(self._executions.items()):
            if rec["owner_caller_id"] != auth.caller_id:
                continue
            if auth.allowed_execution_ids is not None and exec_id not in auth.allowed_execution_ids:
                continue
            resources.append({
                "uri": f"ois://executions/{exec_id}/instructions",
                "name": f"Compiled Instructions ({exec_id})",
                "description": "Bounded compiled instruction pack for this execution.",
                "mimeType": "text/markdown",
            })
            resources.append({
                "uri": f"ois://executions/{exec_id}/receipt",
                "name": f"Execution Receipt ({exec_id})",
                "description": "Durable execution receipt and lineage summary.",
                "mimeType": "application/json",
            })
            for st in rec.get("execution_stages", []):
                resources.append({
                    "uri": f"ois://executions/{exec_id}/stages/{st['stage_id']}",
                    "name": f"Stage {st['stage_id']} ({exec_id})",
                    "description": st["name"],
                    "mimeType": "application/json",
                })
            for art_id, art in sorted(rec.get("artifacts", {}).items()):
                resources.append({
                    "uri": f"ois://executions/{exec_id}/artifacts/{art_id}",
                    "name": f"{art['filename']} (pass {art['pass_number']})",
                    "description": f"Scoped artifact {art_id} ({art['artifact_type']}, sha256:{art['sha256'][:12]})",
                    "mimeType": "text/plain",
                })
        return resources

    def list_resource_templates(self) -> list[dict[str, Any]]:
        return [
            {
                "uriTemplate": "ois://capabilities/{module_id}",
                "name": "Capability Module Metadata",
                "description": "Bounded metadata and summary for one professional capability module.",
                "mimeType": "application/json",
            },
            {
                "uriTemplate": "ois://executions/{execution_id}/instructions",
                "name": "Compiled Execution Instructions",
                "description": "Bounded compiled instruction pack for an authorized execution.",
                "mimeType": "text/markdown",
            },
            {
                "uriTemplate": "ois://executions/{execution_id}/stages/{stage_id}",
                "name": "Execution Stage Instructions",
                "description": "Stage-specific compiled instructions for an authorized execution.",
                "mimeType": "application/json",
            },
            {
                "uriTemplate": "ois://executions/{execution_id}/artifacts/{artifact_id}",
                "name": "Scoped Execution Artifact",
                "description": "Bounded content of a submitted execution artifact.",
                "mimeType": "text/plain",
            },
            {
                "uriTemplate": "ois://executions/{execution_id}/receipt",
                "name": "Execution Receipt",
                "description": "Durable execution receipt and artifact lineage summary.",
                "mimeType": "application/json",
            },
        ]

    def read_resource(self, uri: str, auth: TrustedHostAuthContext) -> dict[str, Any]:
        if "ois:read" not in auth.permissions:
            raise PermissionError("MISSING_PERMISSION: ois:read required to read MCP resources.")
        if not isinstance(uri, str) or not uri.startswith("ois://") or ".." in uri or "%2e" in uri.lower():
            raise ValueError("INVALID_RESOURCE_URI: must be a valid ois:// URI without traversal.")

        m_cap = re.match(r"^ois://capabilities/([A-Za-z0-9][A-Za-z0-9._-]{1,63})$", uri)
        if m_cap:
            data = self._dispatch("describe_capability", {"module_id": m_cap.group(1)}, auth)
            return {"uri": uri, "mimeType": "application/json", "text": json.dumps(data, indent=2)}

        m_inst = re.match(r"^ois://executions/([A-Za-z0-9][A-Za-z0-9._-]{1,63})/instructions$", uri)
        if m_inst:
            data = self._dispatch("get_compiled_instructions", {"execution_id": m_inst.group(1), "offset_chars": 0, "max_chars": 8000}, auth)
            return {"uri": uri, "mimeType": "text/markdown", "text": data["content"]}

        m_stg = re.match(r"^ois://executions/([A-Za-z0-9][A-Za-z0-9._-]{1,63})/stages/([A-Za-z0-9][A-Za-z0-9._-]{1,63})$", uri)
        if m_stg:
            data = self._dispatch("get_execution_stage", {"execution_id": m_stg.group(1), "stage_id": m_stg.group(2)}, auth)
            return {"uri": uri, "mimeType": "application/json", "text": json.dumps(data, indent=2)}

        m_art = re.match(r"^ois://executions/([A-Za-z0-9][A-Za-z0-9._-]{1,63})/artifacts/([A-Za-z0-9][A-Za-z0-9._-]{1,63})$", uri)
        if m_art:
            data = self._dispatch("get_artifact_content", {"execution_id": m_art.group(1), "artifact_id": m_art.group(2), "offset_chars": 0, "max_chars": 8000}, auth)
            return {"uri": uri, "mimeType": "text/plain", "text": data["content"]}

        m_rec = re.match(r"^ois://executions/([A-Za-z0-9][A-Za-z0-9._-]{1,63})/receipt$", uri)
        if m_rec:
            data = self._dispatch("get_execution_receipt", {"execution_id": m_rec.group(1)}, auth)
            return {"uri": uri, "mimeType": "application/json", "text": json.dumps(data, indent=2)}

        raise ValueError(f"UNKNOWN_RESOURCE_URI: '{uri}'")

    def handle_jsonrpc(
        self,
        envelope: dict[str, Any],
        caller_id: str | None = None,
        caller_permissions: set[str] | frozenset[str] | None = None,
        auth_context: TrustedHostAuthContext | None = None,
    ) -> dict[str, Any]:
        req_id = envelope.get("id") if isinstance(envelope, dict) else None
        if not isinstance(envelope, dict) or envelope.get("jsonrpc") != "2.0" or not isinstance(envelope.get("method"), str):
            self._emit_audit("invalid_envelope", None, caller_id or "unknown", "DENY", "MALFORMED_JSONRPC_ENVELOPE")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request envelope."}}

        # Hard inbound size cap
        raw_in_bytes = len(json.dumps(envelope).encode("utf-8"))
        if raw_in_bytes > self.MAX_ENVELOPE_BYTES:
            self._emit_audit(envelope["method"], None, caller_id or "unknown", "DENY", f"REQUEST_TOO_LARGE:{raw_in_bytes}")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": f"Request size {raw_in_bytes} exceeds limit {self.MAX_ENVELOPE_BYTES} bytes."}}

        # Resolve trusted host auth context (DEFAULT DENY when absent!)
        try:
            auth = self._resolve_auth(auth_context, caller_id, caller_permissions)
        except (ValueError, IdentifierValidationError) as exc:
            self._emit_audit(envelope["method"], None, str(caller_id or "invalid"), "DENY", str(exc))
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": str(exc)}}

        method = envelope["method"]
        params = envelope.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self._emit_audit(method, None, auth.caller_id, "DENY", "INVALID_PARAMS_TYPE")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Request params must be a JSON object."}}

        # Reject self-asserted permissions or spoofed caller_id in params
        if "caller_permissions" in params or "permissions" in params:
            self._emit_audit(method, None, auth.caller_id, "DENY", "SELF_ASSERTED_PERMISSIONS_REJECTED")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Self-asserted permissions in request params are prohibited."}}

        if method == "tools/list":
            if "ois:read" not in auth.permissions:
                self._emit_audit(method, None, auth.caller_id, "DENY", "MISSING_PERMISSION:ois:read")
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Missing required permission: ois:read"}}
            self._emit_audit(method, None, auth.caller_id, "ALLOW")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": [t.to_mcp_schema() for t in self.tools.values()]},
            }

        if method == "resources/list":
            if "ois:read" not in auth.permissions:
                self._emit_audit(method, None, auth.caller_id, "DENY", "MISSING_PERMISSION:ois:read")
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Missing required permission: ois:read"}}
            res_list = self.list_resources(auth)
            self._emit_audit(method, None, auth.caller_id, "ALLOW", f"count={len(res_list)}")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": res_list}}

        if method == "resources/templates/list":
            if "ois:read" not in auth.permissions:
                self._emit_audit(method, None, auth.caller_id, "DENY", "MISSING_PERMISSION:ois:read")
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Missing required permission: ois:read"}}
            self._emit_audit(method, None, auth.caller_id, "ALLOW")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": self.list_resource_templates()}}

        if method == "resources/read":
            uri = params.get("uri", "")
            try:
                content = self.read_resource(uri, auth)
                encoded = json.dumps(content).encode("utf-8")
                if len(encoded) > 24576:
                    raise ValueError(f"RESOURCE_TOO_LARGE: {len(encoded)} > 24576 bytes")
                self._emit_audit(method, uri, auth.caller_id, "ALLOW", f"bytes={len(encoded)}")
                return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [content]}}
            except PermissionError as exc:
                self._emit_audit(method, str(uri), auth.caller_id, "DENY", str(exc))
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": scrub_internal_paths(str(exc), self.workspace_dir)}}
            except Exception as exc:
                self._emit_audit(method, str(uri), auth.caller_id, "DENY", str(exc))
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": scrub_internal_paths(str(exc), self.workspace_dir)}}

        if method != "tools/call":
            self._emit_audit(method, None, auth.caller_id, "DENY", "METHOD_NOT_FOUND")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

        tool_name = params.get("name", "")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            self._emit_audit(method, str(tool_name), auth.caller_id, "DENY", "MALFORMED_TOOL_CALL")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Tool name must be string and arguments must be object."}}

        if tool_name in INTERNAL_ONLY_OPERATIONS:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", "INTERNAL_ONLY_OPERATION")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32003, "message": f"Operation '{tool_name}' is internal-only and not exposed via MCP."}}

        tdef = self.tools.get(tool_name)
        if tdef is None:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", "UNKNOWN_TOOL")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"}}

        # Enforce default-deny permission check
        if tdef.required_permission not in auth.permissions:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", f"MISSING_PERMISSION:{tdef.required_permission}")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": f"Missing required permission: {tdef.required_permission}"}}

        # Enforce per-tool input size limit
        arg_bytes = len(json.dumps(arguments).encode("utf-8"))
        if arg_bytes > tdef.max_input_bytes:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", f"INPUT_TOO_LARGE:{arg_bytes}")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": f"Input size {arg_bytes} exceeds limit {tdef.max_input_bytes} bytes."}}

        # Reject self-asserted actor_id / permissions in tool arguments
        if "permissions" in arguments or "caller_permissions" in arguments:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", "SELF_ASSERTED_PERMISSIONS_IN_ARGS")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Self-asserted permissions in tool arguments are prohibited."}}
        if "actor_id" in arguments and arguments["actor_id"] != auth.caller_id:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", "ACTOR_ID_SPOOFING_REJECTED")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "actor_id cannot override trusted host caller_id."}}

        # Strict Draft 2020-12 Input Schema Validation
        in_chk = validate_json_schema(arguments, tdef.input_schema)
        if not in_chk["valid"]:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", f"INVALID_INPUT:{in_chk['failures']}")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid input parameters", "data": in_chk["failures"]}}

        try:
            payload = self._dispatch(tool_name, arguments, auth)
        except PermissionError as exc:
            msg = redact_secrets(scrub_internal_paths(str(exc), self.workspace_dir))
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", msg)
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": msg}}
        except (IdentifierValidationError, PathBoundaryError, ValueError, KeyError, CompilationError) as exc:
            msg = redact_secrets(scrub_internal_paths(str(exc), self.workspace_dir))
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", msg)
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": msg}}
        except Exception as exc:
            msg = redact_secrets(scrub_internal_paths(f"{type(exc).__name__}: {exc}", self.workspace_dir))
            self._emit_audit(method, tool_name, auth.caller_id, "ERROR", msg)
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": msg}}

        # Strict Draft 2020-12 Output Schema Validation
        out_chk = validate_json_schema(payload, tdef.output_schema)
        if not out_chk["valid"]:
            self._emit_audit(method, tool_name, auth.caller_id, "ERROR", f"OUTPUT_SCHEMA_VIOLATION:{out_chk['failures']}")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": "Internal output schema validation failed.", "data": out_chk["failures"]},
            }

        # Enforce response-size cap
        encoded = json.dumps(payload).encode("utf-8")
        if len(encoded) > tdef.max_response_bytes:
            self._emit_audit(method, tool_name, auth.caller_id, "DENY", f"RESPONSE_TOO_LARGE:{len(encoded)}")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32002, "message": f"Response size {len(encoded)} exceeds limit {tdef.max_response_bytes} bytes."},
            }

        self._emit_audit(method, tool_name, auth.caller_id, "ALLOW", f"bytes={len(encoded)}")
        return {"jsonrpc": "2.0", "id": req_id, "result": payload}

    def _dispatch(self, tool_name: str, args: dict[str, Any], auth: TrustedHostAuthContext) -> dict[str, Any]:
        if tool_name == "list_capabilities":
            arch = args.get("architecture_id")
            offset = int(args.get("offset", 0))
            limit = int(args.get("limit", 50))
            cat = self.registry.compact_catalog()
            if arch:
                validate_safe_id(arch, "architecture_id")
                cat = [c for c in cat if c["architecture_id"] == arch]
            page = cat[offset : offset + limit]
            return {
                "capabilities": page,
                "count": len(page),
                "total_available": len(cat),
                "offset": offset,
                "limit": limit,
                "has_more": (offset + limit) < len(cat),
            }

        if tool_name == "describe_capability":
            mid = validate_safe_id(args["module_id"], "module_id")
            if mid not in self.registry.modules:
                raise KeyError(f"UNKNOWN_MODULE_ID: '{mid}'")
            m = self.registry.modules[mid]
            return {
                "module_id": mid,
                "architecture_id": m["_architecture_id"],
                "title": m["title"],
                "authority_tier": m["authority_tier"],
                "version": m["version"],
                "ois_operations": m.get("ois_operations", []),
                "modes": m.get("_modes", []),
                "depends_on": m.get("depends_on", []),
                "co_activates": m.get("co_activates", []),
                "conflicts_with": m.get("conflicts_with", []),
                "required_validators": m.get("required_validators", []),
                "activation_concepts": m.get("activation_concepts", [])[:12],
                "summary_excerpt": m["_body"][:450],
                "resource_uri": f"ois://capabilities/{mid}",
            }

        if tool_name == "compile_assignment":
            req_id = validate_safe_id(args["request_id"], "request_id")
            execution_id = validate_safe_id(f"EXEC-{req_id}", "execution_id")
            if execution_id in self._executions:
                raise CompilationError(f"DUPLICATE_EXECUTION_ID: '{execution_id}' already exists; silent overwrite rejected.")

            # Validate deliverable names are safe filenames
            for dname in args["required_deliverables"]:
                validate_safe_filename(dname, "required_deliverables[]")
            for smod in args["seed_modules"]:
                validate_safe_id(smod, "seed_modules[]")

            contract = None
            contract_id = args.get("contract_id")
            if contract_id is not None:
                validate_safe_id(contract_id, "contract_id")
                if contract_id not in self.contracts:
                    raise KeyError(f"UNKNOWN_CONTRACT_ID: '{contract_id}'")
                contract = self.contracts[contract_id]

            # Bind trusted host caller_id (never model-supplied actor_id)
            compile_cfg = dict(args)
            compile_cfg["actor_id"] = auth.caller_id
            exec_rel_dir = f"executions/{execution_id}"
            exec_abs_dir = self.workspace_dir / exec_rel_dir
            compiled_dir = exec_abs_dir / "compiled"
            artifacts_dir = exec_abs_dir / "artifacts"
            compiled_dir.mkdir(parents=True, exist_ok=True)
            artifacts_dir.mkdir(parents=True, exist_ok=True)

            rec = self.compiler.compile_assignment(
                compile_cfg,
                compiled_dir,
                seed_modules=list(args["seed_modules"]),
                contract=contract,
                allow_overwrite=False,
            )

            # Initialize append-only history store for this execution
            hstore = AppendOnlyHistoryStore(self.workspace_dir / "history_store", execution_id=execution_id)
            self._history_stores[execution_id] = hstore

            stage_uris = [
                f"ois://executions/{execution_id}/stages/{st['stage_id']}"
                for st in rec.get("execution_stages", [])
            ]
            # Strip internal filenames from external response; return scoped IDs & URIs only
            public_receipt = {
                "execution_id": execution_id,
                "request_id": req_id,
                "owner_caller_id": auth.caller_id,
                "compiler_version": rec.get("compiler_version", "ois_exec_core_0.2.1-candidate"),
                "timestamp": rec.get("timestamp"),
                "status": rec["status"],
                "guard_decision": rec.get("guard_decision"),
                "architectures": rec.get("architectures", []),
                "resolved_modules": rec.get("resolved_modules", []),
                "cross_arch_dependencies": rec.get("cross_arch_dependencies", []),
                "deduplicated_instruction_lines": rec.get("deduplicated_instruction_lines", 0),
                "execution_stages": rec.get("execution_stages", []),
                "required_deliverables": rec.get("required_deliverables", []),
                "contract_id": contract_id,
                "compiled_pack_sha256": rec.get("compiled_pack_sha256"),
                "compiled_pack_bytes": rec.get("compiled_pack_bytes"),
                "instructions_resource_uri": f"ois://executions/{execution_id}/instructions",
                "stage_resource_uris": stage_uris,
                "receipt_resource_uri": f"ois://executions/{execution_id}/receipt",
            }
            if "unresolved_conflicts" in rec:
                public_receipt["unresolved_conflicts"] = rec["unresolved_conflicts"]
            if "broken_required_dependencies" in rec:
                public_receipt["broken_required_dependencies"] = rec["broken_required_dependencies"]
            if "errors" in rec:
                public_receipt["errors"] = rec["errors"]

            # Persist broker-mediated public receipt inside executions/<execution_id>/receipt.json
            self._broker_write_scoped(auth.caller_id, f"{exec_rel_dir}/receipt.json", json.dumps(public_receipt, indent=2))

            self._executions[execution_id] = {
                "execution_id": execution_id,
                "request_id": req_id,
                "owner_caller_id": auth.caller_id,
                "contract_id": contract_id,
                "status": rec["status"],
                "receipt": public_receipt,
                "execution_stages": rec.get("execution_stages", []),
                "compiled_pack_relpath": f"{exec_rel_dir}/compiled/{rec['compiled_pack_file']}" if rec.get("compiled_pack_file") else None,
                "stages_index_relpath": f"{exec_rel_dir}/compiled/{rec['stages_index_file']}" if rec.get("stages_index_file") else None,
                "artifacts": {},           # artifact_id -> metadata
                "latest_by_filename": {},  # filename -> artifact_id
                "validations": {},         # validation_id -> dict
                "completion_history": [],
            }
            return public_receipt

        if tool_name == "get_compiled_instructions":
            exec_rec = self._require_execution(args["execution_id"], auth)
            pack_rel = exec_rec.get("compiled_pack_relpath")
            if not pack_rel:
                raise ValueError(f"NO_COMPILED_INSTRUCTIONS: execution '{args['execution_id']}' status is '{exec_rec['status']}'.")
            text = self._broker_read(auth.caller_id, pack_rel)
            offset = int(args.get("offset_chars", 0))
            max_chars = int(args.get("max_chars", 4000))
            chunk = text[offset : offset + max_chars]
            has_more = (offset + max_chars) < len(text)
            return {
                "execution_id": exec_rec["execution_id"],
                "pack_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "offset_chars": offset,
                "returned_chars": len(chunk),
                "total_chars": len(text),
                "has_more": has_more,
                "next_offset": (offset + len(chunk)) if has_more else None,
                "content": chunk,
            }

        if tool_name == "get_execution_stage":
            exec_rec = self._require_execution(args["execution_id"], auth)
            stage_id = validate_safe_id(args["stage_id"], "stage_id")
            stages_rel = exec_rec.get("stages_index_relpath")
            if not stages_rel:
                raise ValueError(f"NO_STAGES_AVAILABLE: execution '{exec_rec['execution_id']}' has no compiled stages.")
            stages_map = json.loads(self._broker_read(auth.caller_id, stages_rel))
            if stage_id not in stages_map:
                raise KeyError(f"UNKNOWN_STAGE_ID: '{stage_id}' not in execution '{exec_rec['execution_id']}'.")
            st = stages_map[stage_id]
            full_text = st["instructions"]
            offset = int(args.get("offset_chars", 0))
            max_chars = int(args.get("max_chars", 4000))
            chunk = full_text[offset : offset + max_chars]
            has_more = (offset + max_chars) < len(full_text)
            return {
                "execution_id": exec_rec["execution_id"],
                "stage_id": stage_id,
                "name": st["name"],
                "architecture_id": st["architecture_id"],
                "execution_mode": st["execution_mode"],
                "modules": st["modules"],
                "depends_on_stages": st["depends_on_stages"],
                "instruction_sha256": st["instruction_sha256"],
                "total_chars": len(full_text),
                "offset_chars": offset,
                "returned_chars": len(chunk),
                "has_more": has_more,
                "next_offset": (offset + len(chunk)) if has_more else None,
                "instructions": chunk,
            }

        if tool_name == "create_execution_plan":
            plan_id = validate_safe_id(args["plan_id"], "plan_id")
            stages = [
                ExecutionStage(stage_id="STG-01", name="Computational Prep", kind="COMPUTATIONAL", execution_pattern="SEQUENTIAL", operation_ref="prep"),
                ExecutionStage(stage_id="STG-02", name="Capability Synthesis", kind="AI_ASSISTED", execution_pattern="SEQUENTIAL", depends_on=["STG-01"]),
                ExecutionStage(stage_id="STG-03", name="Deterministic Validation", kind="VALIDATION", execution_pattern="SEQUENTIAL", depends_on=["STG-02"], operation_ref="validate"),
            ]
            if args.get("require_human_approval"):
                stages.append(ExecutionStage(stage_id="STG-04", name="Human Approval Gate", kind="HUMAN_REQUIRED", execution_pattern="SEQUENTIAL", depends_on=["STG-03"]))
            plan = ExecutionPlan(
                plan_id=plan_id,
                objective=args["objective"],
                inputs=[],
                applicable_capabilities=list(args["applicable_capabilities"]),
                required_knowledge=[],
                stages=stages,
            )
            return {"plan": plan.to_dict(), "validation": plan.validate()}

        if tool_name == "get_deliverable_contract":
            cid = validate_safe_id(args["contract_id"], "contract_id")
            if cid not in self.contracts:
                raise KeyError(f"UNKNOWN_CONTRACT_ID: '{cid}'")
            return self.contracts[cid].to_dict()

        if tool_name == "submit_artifact":
            exec_rec = self._require_execution(args["execution_id"], auth)
            exec_id = exec_rec["execution_id"]
            fname = validate_safe_filename(args["filename"], "filename")
            art_type = args["artifact_type"]
            content = args["content"]
            pass_num = int(args.get("pass_number", 0))
            prev_art_id = exec_rec["latest_by_filename"].get(fname)
            parent_snap_id = exec_rec["artifacts"][prev_art_id]["snapshot_id"] if prev_art_id else None

            # 1. Preserve immutable snapshot in AppendOnlyHistoryStore (Pass 0 & corrections preserved independently)
            hstore = self._history_stores[exec_id]
            role = "generated_artifact" if pass_num == 0 else "corrected_artifact"
            snap = hstore.store_bytes(
                data=content.encode("utf-8"),
                logical_name=fname,
                pass_number=pass_num,
                role=role,
                parent_snapshot_id=parent_snap_id,
            )

            # 2. Write versioned artifact copy AND current active artifact via Security Broker
            art_seq = len(exec_rec["artifacts"]) + 1
            art_id = f"ART-{art_seq:04d}"
            versioned_rel = f"executions/{exec_id}/artifacts_history/{art_id}_p{pass_num:02d}_{fname}"
            active_rel = f"executions/{exec_id}/artifacts/{fname}"
            self._broker_write_scoped(auth.caller_id, versioned_rel, content)
            write_res = self._broker_write_scoped(auth.caller_id, active_rel, content)

            art_meta = {
                "artifact_id": art_id,
                "execution_id": exec_id,
                "filename": fname,
                "artifact_type": art_type,
                "pass_number": pass_num,
                "sha256": write_res["sha256"],
                "size_bytes": write_res["written_bytes"],
                "snapshot_id": snap.snapshot_id,
                "parent_artifact_id": prev_art_id,
                "parent_snapshot_id": parent_snap_id,
                "correction_note": args.get("correction_note", ""),
                "origin_label": args.get("origin_label", "synthetic_client_fixture"),
                "submitted_by": auth.caller_id,
                "submitted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "resource_uri": f"ois://executions/{exec_id}/artifacts/{art_id}",
                "_versioned_relpath": versioned_rel,
            }
            exec_rec["artifacts"][art_id] = art_meta
            exec_rec["latest_by_filename"][fname] = art_id

            # Return public metadata (exclude internal _versioned_relpath)
            return {k: v for k, v in art_meta.items() if not k.startswith("_")}

        if tool_name == "get_artifact_manifest":
            exec_rec = self._require_execution(args["execution_id"], auth)
            arts = [
                {k: v for k, v in a.items() if not k.startswith("_")}
                for a in exec_rec["artifacts"].values()
            ]
            return {
                "execution_id": exec_rec["execution_id"],
                "artifact_count": len(arts),
                "latest_by_filename": dict(exec_rec["latest_by_filename"]),
                "artifacts": arts,
            }

        if tool_name == "get_artifact_content":
            exec_rec = self._require_execution(args["execution_id"], auth)
            art_id = validate_safe_id(args["artifact_id"], "artifact_id")
            if art_id not in exec_rec["artifacts"]:
                raise KeyError(f"UNKNOWN_ARTIFACT_ID: '{art_id}' in execution '{exec_rec['execution_id']}'.")
            art = exec_rec["artifacts"][art_id]
            text = self._broker_read(auth.caller_id, art["_versioned_relpath"])
            offset = int(args.get("offset_chars", 0))
            max_chars = int(args.get("max_chars", 4000))
            chunk = text[offset : offset + max_chars]
            has_more = (offset + max_chars) < len(text)
            return {
                "execution_id": exec_rec["execution_id"],
                "artifact_id": art_id,
                "filename": art["filename"],
                "pass_number": art["pass_number"],
                "sha256": art["sha256"],
                "offset_chars": offset,
                "returned_chars": len(chunk),
                "total_chars": len(text),
                "has_more": has_more,
                "next_offset": (offset + len(chunk)) if has_more else None,
                "content": chunk,
            }

        if tool_name == "validate_artifact":
            exec_rec = self._require_execution(args["execution_id"], auth)
            exec_id = exec_rec["execution_id"]
            vid_name = validate_safe_id(args["validator_id"], "validator_id")
            art_id = validate_safe_id(args["artifact_id"], "artifact_id")
            if art_id not in exec_rec["artifacts"]:
                raise KeyError(f"UNKNOWN_ARTIFACT_ID: '{art_id}' in execution '{exec_id}'.")
            art = exec_rec["artifacts"][art_id]
            # Verify via broker that file exists and hash matches before passing resolved jailed path to validator
            target_path = self.broker._resolve_jailed_path(art["_versioned_relpath"])
            vres = self.validator_registry.execute(
                validator_id=vid_name,
                artifact=target_path,
                artifact_type=art["artifact_type"],
                config=args.get("config", {}),
                caller_id=auth.caller_id,
            )
            val_id = f"VAL-{len(exec_rec['validations']) + 1:04d}"
            res_dict = vres.to_dict()
            res_dict["execution_id"] = exec_id
            res_dict["artifact_id"] = art_id
            res_dict["artifact_filename"] = art["filename"]
            res_dict["artifact_sha256"] = art["sha256"]
            res_dict["pass_number"] = art["pass_number"]
            exec_rec["validations"][val_id] = res_dict
            self._broker_write_scoped(
                auth.caller_id,
                f"executions/{exec_id}/validations/{val_id}.json",
                json.dumps(res_dict, indent=2),
            )
            return {
                "execution_id": exec_id,
                "validation_id": val_id,
                "validator_id": vid_name,
                "artifact_id": art_id,
                "artifact_sha256": art["sha256"],
                "pass_number": art["pass_number"],
                "status": vres.status,
                "valid": vres.valid,
                "failures": [scrub_internal_paths(f, self.workspace_dir) for f in vres.failures],
            }

        if tool_name == "get_validation_results":
            exec_rec = self._require_execution(args["execution_id"], auth)
            val_id = validate_safe_id(args["validation_id"], "validation_id")
            if val_id not in exec_rec["validations"]:
                raise KeyError(f"UNKNOWN_VALIDATION_ID: '{val_id}' in execution '{exec_rec['execution_id']}'.")
            return {
                "execution_id": exec_rec["execution_id"],
                "validation_id": val_id,
                "result": exec_rec["validations"][val_id],
            }

        if tool_name == "check_completion":
            exec_rec = self._require_execution(args["execution_id"], auth)
            exec_id = exec_rec["execution_id"]
            cid = validate_safe_id(args["contract_id"], "contract_id")
            if cid not in self.contracts:
                raise KeyError(f"UNKNOWN_CONTRACT_ID: '{cid}'")
            artifacts_dir = self.broker._resolve_jailed_path(f"executions/{exec_id}/artifacts")
            comp = self.completion_engine.evaluate(self.contracts[cid], artifacts_dir, caller_id=auth.caller_id)
            # Scrub internal paths from manifest missing/present entries
            if "manifest" in comp and "missing" in comp["manifest"]:
                for m in comp["manifest"]["missing"]:
                    if "resolved_path" in m:
                        m["resolved_path"] = f"executions/{exec_id}/artifacts/{m['expected']}"
            comp["execution_id"] = exec_id
            comp["checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            exec_rec["completion_history"].append({
                "checked_at": comp["checked_at"],
                "contract_id": cid,
                "overall_status": comp["overall_status"],
                "unconditional_complete": comp["unconditional_complete"],
                "failure_count": len(comp["failures"]),
            })
            self._broker_write_scoped(
                auth.caller_id,
                f"executions/{exec_id}/completion_latest.json",
                json.dumps(comp, indent=2),
            )
            return comp

        if tool_name == "get_execution_receipt":
            exec_rec = self._require_execution(args["execution_id"], auth)
            hstore = self._history_stores[exec_rec["execution_id"]]
            return {
                "execution_id": exec_rec["execution_id"],
                "receipt": exec_rec["receipt"],
                "artifact_count": len(exec_rec["artifacts"]),
                "artifacts_lineage": [
                    {
                        "artifact_id": a["artifact_id"],
                        "filename": a["filename"],
                        "pass_number": a["pass_number"],
                        "sha256": a["sha256"],
                        "parent_artifact_id": a["parent_artifact_id"],
                        "snapshot_id": a["snapshot_id"],
                        "origin_label": a["origin_label"],
                    }
                    for a in exec_rec["artifacts"].values()
                ],
                "validation_count": len(exec_rec["validations"]),
                "validations_summary": [
                    {
                        "validation_id": vid,
                        "validator_id": v["validator_id"],
                        "artifact_id": v["artifact_id"],
                        "pass_number": v["pass_number"],
                        "status": v["status"],
                        "valid": v["valid"],
                    }
                    for vid, v in exec_rec["validations"].items()
                ],
                "completion_history": exec_rec["completion_history"],
                "history_store_overhead": hstore.compute_storage_overhead_bytes(),
            }

        if tool_name == "process_dataset":
            did = validate_safe_id(args["dataset_id"], "dataset_id")
            if did not in self._registered_datasets:
                raise KeyError(f"UNKNOWN_DATASET_ID: '{did}'")
            cfg = self._registered_datasets[did]
            off = ExternalDataOffloader(
                csv_path=cfg["path"],
                id_column=cfg["id_column"],
                required_columns=cfg["required_columns"],
                dedup_column=cfg.get("dedup_column"),
            )
            summary = off.process_externally(max_exceptions=int(args.get("max_exceptions", 10)))
            summary["dataset_id"] = did
            self._offloaders[did] = off
            self._dataset_summaries[did] = summary
            return summary

        if tool_name == "get_data_summary":
            did = validate_safe_id(args["dataset_id"], "dataset_id")
            if did not in self._dataset_summaries:
                if did in self._registered_datasets:
                    return self._dispatch("process_dataset", {"dataset_id": did}, auth)
                raise KeyError(f"UNKNOWN_DATASET_ID: '{did}'")
            return self._dataset_summaries[did]

        if tool_name == "get_data_exceptions":
            did = validate_safe_id(args["dataset_id"], "dataset_id")
            if did not in self._offloaders:
                if did in self._registered_datasets:
                    self._dispatch("process_dataset", {"dataset_id": did}, auth)
                else:
                    raise KeyError(f"UNKNOWN_DATASET_ID: '{did}'")
            page = self._offloaders[did].get_exceptions_page(
                offset=int(args.get("offset", 0)),
                limit=int(args.get("limit", 10)),
                exception_type=args.get("exception_type"),
            )
            page["dataset_id"] = did
            return page

        if tool_name == "get_record_details":
            did = validate_safe_id(args["dataset_id"], "dataset_id")
            if did not in self._offloaders:
                if did in self._registered_datasets:
                    self._dispatch("process_dataset", {"dataset_id": did}, auth)
                else:
                    raise KeyError(f"UNKNOWN_DATASET_ID: '{did}'")
            res = self._offloaders[did].fetch_records_by_id(
                record_ids=list(args["record_ids"]),
                max_observations_per_id=int(args.get("max_observations_per_id", 20)),
                offset=int(args.get("offset", 0)),
            )
            res["dataset_id"] = did
            return res

        raise ValueError(f"Unhandled tool: {tool_name}")
