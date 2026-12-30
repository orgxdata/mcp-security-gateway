#!/usr/bin/env python3
"""
OIS PLATFORM — Cross-Platform Local MCP Stdio Server (v0.2.3-remote-dev).

Windows & POSIX Improvements over v0.2.1:
  - Explicitly reconfigures `sys.stdin` and `sys.stdout` to UTF-8 with LF (`\\n`) line endings
    so Windows PowerShell 5.1 never corrupts JSON-RPC 2.0 framing with `cp1252` or `\\r\\n`.
  - Auto-resolves bundled CKA Phase V modules, DKA Phase I modules, DKA schema, and relative
    dataset paths inside `bundled_modules/` and `fixtures/` when CLI flags are omitted.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ois_exec_core import (
    CompletionEngine,
    DeliverableContract,
    DeliverableSpec,
    LocalMCPAdapter,
    MultiArchitectureCompiler,
    PolicyGuard,
    TrustedHostAuthContext,
    ValidatorRegistry,
)
from ois_exec_core.adapters import (
    build_federated_cka_dka_registry,
    register_cka_validators,
    register_dka_validators,
)


SERVER_NAME = "ois-platform-shared-execution-core"
SERVER_VERSION = "0.2.3-remote-dev"
SUPPORTED_PROTOCOL_VERSIONS = [
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
]
DEFAULT_PROTOCOL_VERSION = "2025-11-25"

DEFAULT_CKA_MODULES_DIR = REPO_ROOT / "bundled_modules" / "demo_cka" / "modules"
DEFAULT_DKA_MODULES_DIR = REPO_ROOT / "bundled_modules" / "demo_dka" / "modules"
DEFAULT_DKA_SCHEMA_PATH = REPO_ROOT / "bundled_modules" / "demo_dka" / "schemas" / "dka_module.schema.json"
DEFAULT_DATASETS_CONFIG = REPO_ROOT / "fixtures" / "registered_datasets.json"
DEFAULT_WORKSPACE_DIR = REPO_ROOT / "isolated_workspaces" / "default_ws"


def _log_stderr(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sys.stderr.write(f"[{ts}] [ois-mcp-server] {msg}\n")
    sys.stderr.flush()


def load_registered_datasets(datasets_config_path: Path | None) -> dict[str, dict[str, Any]]:
    """Load registered datasets JSON, resolving relative paths cleanly against REPO_ROOT."""
    if datasets_config_path is None or not datasets_config_path.exists():
        return {}
    raw = json.loads(datasets_config_path.read_text(encoding="utf-8"))
    resolved: dict[str, dict[str, Any]] = {}
    for did, cfg in raw.items():
        c = dict(cfg)
        p = Path(c["path"])
        if not p.is_absolute():
            p = (REPO_ROOT / p).resolve()
        c["path"] = str(p)
        resolved[did] = c
    return resolved


def build_default_contracts() -> dict[str, DeliverableContract]:
    cka_contract = DeliverableContract(
        contract_id="CNT-EXP-B-CKA",
        task_id="EXP-B-CKA-BRAND-SPEC",
        architecture_id="CKA",
        objective="Produce an accessible visual brand specification meeting WCAG AA contrast (>= 4.5:1) and structural completeness.",
        deliverables=[
            DeliverableSpec(
                filename="brand_specification.md",
                format="markdown",
                role="Primary brand and accessibility specification",
                min_bytes=120,
                min_words=35,
                required_sections=[
                    ("Color Palette", "color palette"),
                    ("Typography", "typography"),
                    ("Accessibility Verification", "accessibility verification"),
                ],
                required_validators=[{"validator_id": "CKA-VAL-WCAG", "config": {"min_ratio": 4.5}}],
            )
        ],
    )
    dka_contract = DeliverableContract(
        contract_id="CNT-EXP-C-DKA",
        task_id="EXP-C-DKA-RECON",
        architecture_id="DKA",
        objective="Reconcile synthetic provider organizations and locations with preserved conflict provenance and valid foreign keys.",
        deliverables=[
            DeliverableSpec(
                filename="orgs_reconciled.csv",
                format="csv",
                role="Reconciled organizations table",
                min_bytes=40,
                required_columns=["org_id", "org_name", "status", "conflict_flag"],
                primary_key="org_id",
                min_rows=3,
            ),
            DeliverableSpec(
                filename="locations_reconciled.csv",
                format="csv",
                role="Reconciled locations table",
                min_bytes=40,
                required_columns=["loc_id", "org_id", "city"],
                primary_key="loc_id",
                min_rows=2,
                foreign_keys=[{"column": "org_id", "ref_file": "orgs_reconciled.csv", "ref_column": "org_id"}],
            ),
            DeliverableSpec(
                filename="reconciliation_notes.md",
                format="markdown",
                role="Reconciliation provenance and conflict disposition log",
                min_bytes=80,
                min_words=20,
                required_sections=[
                    ("Conflict Disposition", "conflict disposition"),
                    ("Provenance Summary", "provenance summary"),
                ],
            ),
        ],
    )
    cross_contract = DeliverableContract(
        contract_id="CNT-EXP-E-CROSS",
        task_id="EXP-E-CKA-DKA-CROSS",
        architecture_id="CROSS_ARCH",
        objective="Create a brand communications specification grounded in reconciled customer research data.",
        deliverables=[
            DeliverableSpec(
                filename="research_segments.csv",
                format="csv",
                role="Reconciled customer research segments (DKA)",
                min_bytes=40,
                required_columns=["segment_id", "segment_name", "status"],
                primary_key="segment_id",
                min_rows=2,
            ),
            DeliverableSpec(
                filename="research_findings.csv",
                format="csv",
                role="Segment-linked customer research findings (DKA)",
                min_bytes=40,
                required_columns=["finding_id", "segment_id", "summary"],
                primary_key="finding_id",
                min_rows=2,
                foreign_keys=[{"column": "segment_id", "ref_file": "research_segments.csv", "ref_column": "segment_id"}],
            ),
            DeliverableSpec(
                filename="brand_comms_spec.md",
                format="markdown",
                role="Accessible brand & communications specification informed by customer research (CKA)",
                min_bytes=120,
                min_words=35,
                required_sections=[
                    ("Audience Insights", "audience insights"),
                    ("Visual Identity Tokens", "visual identity tokens"),
                    ("Accessibility Compliance", "accessibility compliance"),
                ],
                required_validators=[{"validator_id": "CKA-VAL-WCAG", "config": {"min_ratio": 4.5}}],
            ),
        ],
    )
    return {
        cka_contract.contract_id: cka_contract,
        dka_contract.contract_id: dka_contract,
        cross_contract.contract_id: cross_contract,
    }


class OISMCPStdioServer:
    """Spec-compliant MCP stdio JSON-RPC 2.0 server backed by Core v0.2.3 LocalMCPAdapter."""

    def __init__(
        self,
        adapter: LocalMCPAdapter,
        auth_context: TrustedHostAuthContext,
        audit_output_path: Path | None = None,
    ):
        self.adapter = adapter
        self.auth_context = auth_context
        self.audit_output_path = audit_output_path
        self.state = "UNINITIALIZED"
        self.negotiated_protocol_version: str | None = None
        self.client_info: dict[str, Any] = {}

    def _make_error(self, req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return self._make_error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request: must be JSON-RPC 2.0 object with string method.")

        method = msg["method"]
        req_id = msg.get("id")
        is_notification = "id" not in msg
        params = msg.get("params") or {}

        if method == "initialize":
            if self.state != "UNINITIALIZED":
                return self._make_error(req_id, -32600, f"Server already in state '{self.state}'; initialize may only be called once.")
            client_proto = str(params.get("protocolVersion", DEFAULT_PROTOCOL_VERSION))
            self.client_info = dict(params.get("clientInfo") or {})
            self.negotiated_protocol_version = client_proto if client_proto in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            self.state = "INITIALIZING"
            _log_stderr(f"initialize protocolVersion={self.negotiated_protocol_version} caller={self.auth_context.caller_id}")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.negotiated_protocol_version,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "instructions": (
                        "OIS PLATFORM Shared Execution Core v0.2.3-remote-dev local stdio MCP server. "
                        "Use list_capabilities -> compile_assignment -> get_execution_stage / get_compiled_instructions "
                        "-> process_dataset / submit_artifact -> validate_artifact / check_completion -> get_execution_receipt."
                    ),
                },
            }

        if method == "notifications/initialized":
            if self.state == "INITIALIZING":
                self.state = "READY"
                _log_stderr("notifications/initialized received; server state=READY")
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "ping":
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if self.state != "READY":
            return self._make_error(
                req_id,
                -32002,
                f"MCP lifecycle violation: server is in state '{self.state}'; complete initialize + notifications/initialized before calling '{method}'.",
            )

        if method in ("tools/list", "resources/list", "resources/templates/list", "resources/read"):
            resp = self.adapter.handle_jsonrpc(msg, auth_context=self.auth_context)
            return None if is_notification else resp

        if method == "tools/call":
            resp = self.adapter.handle_jsonrpc(msg, auth_context=self.auth_context)
            if is_notification:
                return None
            if "error" in resp:
                return resp
            structured = resp["result"]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(structured, sort_keys=True)}],
                    "structuredContent": structured,
                    "isError": False,
                },
            }

        if method.startswith("notifications/"):
            return None

        return self._make_error(req_id, -32601, f"Method not found: '{method}'")

    def serve_stdio(self) -> int:
        # Ensure UTF-8 + LF framing on Windows PowerShell 5.1
        if hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8")
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        _log_stderr(f"Starting {SERVER_NAME} v{SERVER_VERSION} on stdio (caller={self.auth_context.caller_id}, perms={sorted(self.auth_context.permissions)})")
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = self._make_error(None, -32700, f"Parse error: {exc}")
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue

            resp = self.handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()

        if self.audit_output_path is not None:
            self.audit_output_path.parent.mkdir(parents=True, exist_ok=True)
            self.audit_output_path.write_text(json.dumps(self.adapter.audit_events, indent=2), encoding="utf-8")
        _log_stderr(f"Clean stdio EOF shutdown. Total audit events: {len(self.adapter.audit_events)}")
        return 0


def load_auth_config(auth_config_path: Path | None) -> TrustedHostAuthContext:
    if auth_config_path is None:
        return TrustedHostAuthContext.default_deny("unconfigured_default_deny")
    cfg = json.loads(auth_config_path.read_text(encoding="utf-8"))
    allowed_execs = cfg.get("allowed_execution_ids")
    return TrustedHostAuthContext(
        caller_id=cfg["caller_id"],
        permissions=frozenset(cfg.get("permissions", [])),
        auth_source=cfg.get("auth_source", "trusted_host_config_file"),
        allowed_execution_ids=frozenset(allowed_execs) if allowed_execs is not None else None,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="OIS PLATFORM Local MCP Stdio Server (v0.2.3-remote-dev)")
    parser.add_argument("--workspace-dir", default=str(DEFAULT_WORKSPACE_DIR))
    parser.add_argument("--cka-modules-dir", default=str(DEFAULT_CKA_MODULES_DIR))
    parser.add_argument("--dka-modules-dir", default=str(DEFAULT_DKA_MODULES_DIR))
    parser.add_argument("--dka-schema-path", default=str(DEFAULT_DKA_SCHEMA_PATH))
    parser.add_argument("--auth-config", default=None)
    parser.add_argument("--datasets-config", default=str(DEFAULT_DATASETS_CONFIG) if DEFAULT_DATASETS_CONFIG.exists() else None)
    parser.add_argument("--audit-output", default=None)
    args = parser.parse_args()

    fed, load_errors = build_federated_cka_dka_registry(
        Path(args.cka_modules_dir),
        Path(args.dka_modules_dir),
        Path(args.dka_schema_path),
    )
    if load_errors:
        _log_stderr(f"WARNING: module load errors: {load_errors}")

    vreg = ValidatorRegistry()
    register_cka_validators(vreg)
    register_dka_validators(vreg)
    compiler = MultiArchitectureCompiler(fed, PolicyGuard())
    completion_engine = CompletionEngine(vreg)
    contracts = build_default_contracts()
    datasets = load_registered_datasets(Path(args.datasets_config) if args.datasets_config else None)

    adapter = LocalMCPAdapter(
        federated_registry=fed,
        compiler=compiler,
        validator_registry=vreg,
        completion_engine=completion_engine,
        workspace_dir=Path(args.workspace_dir),
        contracts=contracts,
        registered_datasets=datasets,
    )
    auth_ctx = load_auth_config(Path(args.auth_config) if args.auth_config else None)
    server = OISMCPStdioServer(
        adapter=adapter,
        auth_context=auth_ctx,
        audit_output_path=Path(args.audit_output) if args.audit_output else None,
    )
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
