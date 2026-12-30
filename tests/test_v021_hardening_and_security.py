"""
OIS Shared Execution Core v0.2.1 — Comprehensive Hardening, Data Identity,
Authorization/Security, Multi-Process Broker, and Canonical Verification Tests.
"""

from __future__ import annotations

import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ois_exec_core import (
    AppendOnlyHistoryStore,
    BrokerClient,
    CANONICAL_AUTHORITY_DECLARATION_SHA256,
    CANONICAL_OIS_V5_PDF_SHA256,
    CanonicalVerificationError,
    CompletionEngine,
    DeliverableContract,
    DeliverableSpec,
    ExternalDataOffloader,
    FunctionalArchitectureDescriptor,
    HostSecurityBrokerServer,
    INTERNAL_ONLY_OPERATIONS,
    IdentifierValidationError,
    LocalMCPAdapter,
    MultiArchitectureCompiler,
    MultiArchitectureRegistry,
    PathBoundaryError,
    PolicyGuard,
    PortableCanonicalVerifier,
    TrustedHostAuthContext,
    ValidatorRegistry,
    ValidatorSpec,
    resolve_jailed_path,
    validate_safe_filename,
    validate_safe_id,
)


def _make_sample_adapter(tmp_dir: Path) -> tuple[LocalMCPAdapter, Path]:
    desc = FunctionalArchitectureDescriptor(
        architecture_id="CKA",
        display_name="Creative Knowledge Architecture",
        module_id_prefix="CKA-",
        valid_modes=["specification"],
    )
    fed = MultiArchitectureRegistry()
    fed.register_architecture(
        desc,
        modules={
            "CKA-0241": {
                "permanent_id": "CKA-0241",
                "placement_code": "D02-01",
                "title": "Color & Contrast Accessibility",
                "version": "1.0.0",
                "ois_operations": ["CREATE", "REVIEW"],
                "authority_tier": 2,
                "depends_on": [],
                "co_activates": [],
                "conflicts_with": [],
                "modes": ["specification"],
                "mediums": ["general"],
                "activation_concepts": ["color", "contrast", "brand"],
                "_body": "- Enforce WCAG AA contrast >= 4.5:1 for normal text.\n- Provide hex color tokens and luminance ratios.",
                "_sha256": "abc123def4567890",
            }
        },
    )
    vreg = ValidatorRegistry()
    vreg.register(
        ValidatorSpec(
            validator_id="CKA_CONTRAST_CHECK",
            version="1.0.0",
            description="Check contrast marker in markdown",
            architecture_scope="CKA",
            required_artifact_types=("markdown",),
        ),
        lambda path, cfg: (
            {"valid": True, "failures": []}
            if "PASS_CONTRAST" in Path(path).read_text(encoding="utf-8")
            else {"valid": False, "failures": ["CONTRAST_BELOW_THRESHOLD: missing PASS_CONTRAST"]}
        ),
        registrar_id="CKA",
    )
    contract = DeliverableContract(
        contract_id="CNT-CKA-TEST",
        task_id="TASK-TEST",
        architecture_id="CKA",
        objective="Synthetic brand spec",
        deliverables=[
            DeliverableSpec(
                filename="brand_spec.md",
                format="markdown",
                min_bytes=20,
                required_validators=[{"validator_id": "CKA_CONTRAST_CHECK"}],
            )
        ],
    )
    comp = MultiArchitectureCompiler(fed, PolicyGuard())
    eng = CompletionEngine(vreg)
    ds_path = tmp_dir / "test_dataset.csv"
    with ds_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["record_id", "name", "status"])
        w.writeheader()
        w.writerow({"record_id": "REC-001", "name": "Alpha Clinic", "status": "ACTIVE"})
        w.writerow({"record_id": "REC-001", "name": "Beta Hospital", "status": "INACTIVE"})
        w.writerow({"record_id": "REC-002", "name": "Gamma Center", "status": "ACTIVE"})
        w.writerow({"record_id": "REC-002", "name": "Gamma Center", "status": "ACTIVE"})
        w.writerow({"record_id": "REC-003", "name": "Delta Lab", "status": "ACTIVE"})

    ws = tmp_dir / "workspace"
    adapter = LocalMCPAdapter(
        federated_registry=fed,
        compiler=comp,
        validator_registry=vreg,
        completion_engine=eng,
        workspace_dir=ws,
        contracts={contract.contract_id: contract},
        registered_datasets={
            "DS-CONFLICT": {
                "path": ds_path,
                "id_column": "record_id",
                "required_columns": ["record_id", "name", "status"],
                "dedup_column": "name",
            }
        },
    )
    return adapter, ws


class TestDataIdentityAndMultiplicity(unittest.TestCase):
    def test_duplicate_id_distinguishes_exact_vs_conflicting_and_preserves_multiplicity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "obs.csv"
            with csv_path.open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["record_id", "name", "status"])
                w.writeheader()
                w.writerow({"record_id": "REC-001", "name": "Alpha Clinic", "status": "ACTIVE"})
                w.writerow({"record_id": "REC-001", "name": "Beta Hospital", "status": "INACTIVE"})
                w.writerow({"record_id": "REC-002", "name": "Gamma Center", "status": "ACTIVE"})
                w.writerow({"record_id": "REC-002", "name": "Gamma Center", "status": "ACTIVE"})
                w.writerow({"record_id": "REC-003", "name": "Delta Lab", "status": "ACTIVE"})
                w.writerow({"record_id": "", "name": "Missing ID Org", "status": "ACTIVE"})

            off = ExternalDataOffloader(csv_path, id_column="record_id", required_columns=["record_id", "name", "status"])
            summary = off.process_externally(max_exceptions=10)

            self.assertEqual(summary["total_rows_processed_externally"], 6)
            self.assertTrue(summary["multiplicity_preserved"])
            self.assertEqual(summary["identity_conflict_count"], 1)
            self.assertTrue(summary["has_identity_conflicts"])
            self.assertEqual(summary["exact_duplicate_id_count"], 1)
            self.assertEqual(summary["missing_identifier_rows"], 1)

            # Bounded conflict-aware retrieval for REC-001 must return BOTH observations, NOT just last
            details = off.fetch_records_by_id(["REC-001", "REC-002", "REC-003", "REC-999"])
            by_id = {r["record_id"]: r for r in details["records"]}

            self.assertEqual(by_id["REC-001"]["identity_status"], "CONFLICTING_OBSERVATIONS")
            self.assertEqual(by_id["REC-001"]["observation_count"], 2)
            self.assertEqual([o["record"]["name"] for o in by_id["REC-001"]["observations"]], ["Alpha Clinic", "Beta Hospital"])
            self.assertEqual(by_id["REC-001"]["differing_fields"], ["name", "status"])
            self.assertIn("uncertainty_note", by_id["REC-001"])

            self.assertEqual(by_id["REC-002"]["identity_status"], "EXACT_DUPLICATE")
            self.assertEqual(by_id["REC-002"]["observation_count"], 2)
            self.assertEqual(by_id["REC-002"]["differing_fields"], [])

            self.assertEqual(by_id["REC-003"]["identity_status"], "UNIQUE")
            self.assertEqual(by_id["REC-003"]["observation_count"], 1)

            self.assertEqual(by_id["REC-999"]["identity_status"], "NOT_FOUND")
            self.assertEqual(by_id["REC-999"]["observation_count"], 0)

            # Bounded pagination test on conflicting observations
            p1 = off.fetch_records_by_id(["REC-001"], max_observations_per_id=1, offset=0)
            p2 = off.fetch_records_by_id(["REC-001"], max_observations_per_id=1, offset=1)
            self.assertTrue(p1["records"][0]["has_more_observations"])
            self.assertFalse(p2["records"][0]["has_more_observations"])
            self.assertEqual(p1["records"][0]["observations"][0]["record"]["name"], "Alpha Clinic")
            self.assertEqual(p2["records"][0]["observations"][0]["record"]["name"], "Beta Hospital")

    def test_history_store_preserves_duplicate_logical_names_without_silent_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hs = AppendOnlyHistoryStore(Path(td) / "store", execution_id="EXEC-DUP-LOGICAL")
            s1 = hs.store_bytes(b"version-a", "report.md", pass_number=0, role="generated_artifact")
            s2 = hs.store_bytes(b"version-b", "report.md", pass_number=0, role="generated_artifact")
            pfile = hs.record_pass(0, "initial", [s1, s2], {"overall_status": "PASS"})
            rec = json.loads(pfile.read_text(encoding="utf-8"))
            self.assertEqual(rec["duplicate_logical_names_in_pass"], ["report.md"])
            self.assertEqual(len(rec["pre_validation_hashes"]["report.md"]), 2)
            self.assertEqual(len(rec["pre_validation_hashes_all"]), 2)


class TestAuthorizationAndSecurityBoundaries(unittest.TestCase):
    def test_default_deny_and_invalid_permissions_and_spoofing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adapter, _ = _make_sample_adapter(Path(td))
            # 1. Missing permissions -> DEFAULT DENY (never permissive!)
            r_list = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(r_list["error"]["code"], -32001)

            r_call = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_capabilities", "arguments": {}}})
            self.assertEqual(r_call["error"]["code"], -32001)

            # 2. Invalid permissions rejected
            with self.assertRaises(ValueError):
                TrustedHostAuthContext(caller_id="alice", permissions=frozenset({"ois:admin_root"}))
            r_inv = adapter.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                caller_id="alice",
                caller_permissions={"ois:bogus_scope"},
            )
            self.assertEqual(r_inv["error"]["code"], -32001)

            # 3. Self-asserted permissions in params rejected
            read_auth = TrustedHostAuthContext(caller_id="alice", permissions=frozenset({"ois:read"}))
            r_self = adapter.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_capabilities", "permissions": ["ois:compile"], "arguments": {}}},
                auth_context=read_auth,
            )
            self.assertEqual(r_self["error"]["code"], -32001)

            # 4. Unauthorized compile / submit / validate with read-only permissions
            r_comp = adapter.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "compile_assignment",
                        "arguments": {
                            "request_id": "REQ-UNAUTH",
                            "operation": "CREATE",
                            "target_resource": "ois://workspace/test",
                            "objective": "Test",
                            "mode": "specification",
                            "required_deliverables": ["brand_spec.md"],
                            "seed_modules": ["CKA-0241"],
                        },
                    },
                },
                auth_context=read_auth,
            )
            self.assertEqual(r_comp["error"]["code"], -32001)

            r_sub = adapter.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "submit_artifact",
                        "arguments": {"execution_id": "EXEC-REQ-1", "filename": "a.md", "artifact_type": "markdown", "content": "hi"},
                    },
                },
                auth_context=read_auth,
            )
            self.assertEqual(r_sub["error"]["code"], -32001)

    def test_cross_execution_isolation_and_identifier_and_symlink_defenses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adapter, ws = _make_sample_adapter(Path(td))
            full_perms = frozenset({"ois:read", "ois:compile", "ois:plan", "ois:submit", "ois:validate", "ois:data"})
            alice = TrustedHostAuthContext(caller_id="alice_client", permissions=full_perms)
            bob = TrustedHostAuthContext(caller_id="bob_client", permissions=full_perms)

            # Alice compiles an assignment
            comp = adapter.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "compile_assignment",
                        "arguments": {
                            "request_id": "REQ-ALICE-01",
                            "operation": "CREATE",
                            "target_resource": "ois://workspace/alice",
                            "objective": "Create brand spec",
                            "mode": "specification",
                            "required_deliverables": ["brand_spec.md"],
                            "seed_modules": ["CKA-0241"],
                            "contract_id": "CNT-CKA-TEST",
                        },
                    },
                },
                auth_context=alice,
            )
            self.assertIn("result", comp)
            exec_id = comp["result"]["execution_id"]
            self.assertEqual(exec_id, "EXEC-REQ-ALICE-01")
            # Zero internal host paths leaked
            self.assertNotIn(str(ws), json.dumps(comp))

            # Alice submits an artifact
            sub = adapter.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "submit_artifact",
                        "arguments": {
                            "execution_id": exec_id,
                            "filename": "brand_spec.md",
                            "artifact_type": "markdown",
                            "content": "# Brand Spec\nPASS_CONTRAST\n",
                            "pass_number": 0,
                        },
                    },
                },
                auth_context=alice,
            )
            self.assertIn("result", sub)
            art_id = sub["result"]["artifact_id"]

            # Bob attempts cross-execution access (instructions, manifest, artifact content, validate, resource read)
            for idx, (tool, args) in enumerate([
                ("get_compiled_instructions", {"execution_id": exec_id}),
                ("get_artifact_manifest", {"execution_id": exec_id}),
                ("get_artifact_content", {"execution_id": exec_id, "artifact_id": art_id}),
                ("validate_artifact", {"execution_id": exec_id, "validator_id": "CKA_CONTRAST_CHECK", "artifact_id": art_id}),
                ("get_execution_receipt", {"execution_id": exec_id}),
            ], start=20):
                r = adapter.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool, "arguments": args}},
                    auth_context=bob,
                )
                self.assertEqual(r["error"]["code"], -32001, f"Bob should be denied {tool}")

            r_res = adapter.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 30, "method": "resources/read", "params": {"uri": f"ois://executions/{exec_id}/instructions"}},
                auth_context=bob,
            )
            self.assertEqual(r_res["error"]["code"], -32001)

            # Invalid identifiers & path traversal in request_id / filename
            for bad_id in ["../evil", "foo/bar", "a..b", "%2e%2e", ".hidden", "x" * 80, "bad id"]:
                with self.assertRaises(IdentifierValidationError):
                    validate_safe_id(bad_id, "test_id")
            for bad_fn in ["../evil", "foo/bar", "a..b", "%2e%2e", ".hidden", "x" * 135, "bad file"]:
                with self.assertRaises(IdentifierValidationError):
                    validate_safe_filename(bad_fn, "test_file")

            r_trav = adapter.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 31,
                    "method": "tools/call",
                    "params": {
                        "name": "compile_assignment",
                        "arguments": {
                            "request_id": "../../escape",
                            "operation": "CREATE",
                            "target_resource": "ois://workspace/x",
                            "objective": "Escape",
                            "mode": "specification",
                            "required_deliverables": ["a.md"],
                            "seed_modules": ["CKA-0241"],
                        },
                    },
                },
                auth_context=alice,
            )
            self.assertEqual(r_trav["error"]["code"], -32602)

            # Forbidden internal-only operations rejected (-32003)
            for op_name in sorted(INTERNAL_ONLY_OPERATIONS):
                r_forb = adapter.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 40, "method": "tools/call", "params": {"name": op_name, "arguments": {}}},
                    auth_context=alice,
                )
                self.assertEqual(r_forb["error"]["code"], -32003, f"Internal op {op_name} must return -32003")

            # Unregistered validator returns structured MISSING_VALIDATOR, valid=False
            r_unreg = adapter.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 50,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_artifact",
                        "arguments": {"execution_id": exec_id, "validator_id": "UNREGISTERED_VAL", "artifact_id": art_id},
                    },
                },
                auth_context=alice,
            )
            self.assertEqual(r_unreg["result"]["status"], "MISSING_VALIDATOR")
            self.assertFalse(r_unreg["result"]["valid"])

            # Oversized input rejected (-32002)
            r_big = adapter.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 51,
                    "method": "tools/call",
                    "params": {
                        "name": "submit_artifact",
                        "arguments": {
                            "execution_id": exec_id,
                            "filename": "huge.md",
                            "artifact_type": "markdown",
                            "content": "A" * 140000,
                        },
                    },
                },
                auth_context=alice,
            )
            self.assertEqual(r_big["error"]["code"], -32002)

            # Malformed JSON-RPC envelope rejected (-32600)
            r_mal = adapter.handle_jsonrpc({"id": 52, "method": "tools/list"}, auth_context=alice)
            self.assertEqual(r_mal["error"]["code"], -32600)

            # Symlink escape (both direct file symlink and ancestor directory symlink, when host OS permits symlinks)
            outside = Path(td) / "outside_secret.txt"
            outside.write_text("TOP_SECRET", encoding="utf-8")
            outside_dir = Path(td) / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "leak.txt").write_text("LEAK", encoding="utf-8")
            try:
                os.symlink(outside, ws / "evil_file.txt")
                os.symlink(outside_dir, ws / "evil_dir")
            except OSError:
                # Windows without Developer Mode / SeCreateSymbolicLinkPrivilege
                pass
            else:
                with self.assertRaises(PathBoundaryError):
                    resolve_jailed_path(ws, "evil_file.txt")
                with self.assertRaises(PathBoundaryError):
                    resolve_jailed_path(ws, "evil_dir/leak.txt")

    @unittest.skipUnless(hasattr(__import__("socket"), "AF_UNIX"), "POSIX AF_UNIX socket IPC not supported on this host OS")
    def test_multiprocess_broker_isolation_over_af_unix(self) -> None:
        from ois_exec_core.security_broker import _minimal_subprocess_env
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ws = td_path / "ws"
            ws.mkdir()
            (ws / "allowed.txt").write_text("safe-content", encoding="utf-8")
            outside = td_path / "outside.txt"
            outside.write_text("host-secret", encoding="utf-8")
            symlink_created = False
            try:
                os.symlink(outside, ws / "sym_escape.txt")
                symlink_created = True
            except OSError:
                symlink_created = False

            broker = HostSecurityBrokerServer(
                socket_path=td_path / "broker.sock",
                workspace_root=ws,
                state_dir=td_path / "broker_state",
            )
            broker.start_background()
            try:
                tok = broker.issue_session_token("subproc_client", ["read", "scoped_write"])
                sym_call = (
                    "c.call({'session_token': tok, 'tool': 'read_workspace_file', 'args': {'relpath': 'sym_escape.txt'}})"
                    if symlink_created
                    else "c.call({'session_token': tok, 'tool': 'read_workspace_file', 'args': {'relpath': '../outside.txt'}})"
                )
                child_script = (
                    "import json, sys; from pathlib import Path; "
                    f"sys.path.insert(0, {str(SRC_DIR)!r}); "
                    "from ois_exec_core.security_broker import BrokerClient; "
                    "c = BrokerClient(Path(sys.argv[1])); tok = sys.argv[2]; "
                    "out = {"
                    "'valid_read': c.call({'session_token': tok, 'tool': 'read_workspace_file', 'args': {'relpath': 'allowed.txt'}}), "
                    "'forged_token': c.call({'session_token': '{\"payload\":{\"kind\":\"session\",\"actor_id\":\"root\",\"permissions\":[\"read\"],\"exp\":9999999999},\"sig\":\"deadbeef\"}', 'tool': 'read_workspace_file', 'args': {'relpath': 'allowed.txt'}}), "
                    f"'symlink_escape': {sym_call}, "
                    "'unscoped_write': c.call({'session_token': tok, 'tool': 'write_workspace_file', 'args': {'relpath': 'root_file.txt', 'content': 'bad'}}), "
                    "'scoped_write_ok': c.call({'session_token': tok, 'tool': 'write_workspace_file', 'args': {'relpath': 'executions/EXEC-1/ok.txt', 'content': 'good'}}), "
                    "'forbidden_net': c.call({'session_token': tok, 'tool': 'http_request', 'args': {'url': 'https://example.com'}})"
                    "}; print(json.dumps(out))"
                )
                proc = subprocess.run(
                    [sys.executable, "-c", child_script, str(td_path / "broker.sock"), tok],
                    env=_minimal_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                res = json.loads(proc.stdout)
                self.assertEqual(res["valid_read"]["status"], "ALLOW")
                self.assertEqual(res["forged_token"]["status"], "DENY")
                self.assertEqual(res["symlink_escape"]["status"], "DENY")
                self.assertEqual(res["unscoped_write"]["status"], "DENY")
                self.assertEqual(res["scoped_write_ok"]["status"], "ALLOW")
                self.assertEqual(res["forbidden_net"]["status"], "DENY")
            finally:
                broker.stop()


class TestPortableCanonicalVerification(unittest.TestCase):
    def test_missing_and_tampered_canonical_sources_fail_hard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(CanonicalVerificationError):
                PortableCanonicalVerifier(canonical_pdf_path=Path(td) / "nonexistent.pdf").verify_source_hash()
            fake = Path(td) / "fake.pdf"
            fake.write_bytes(b"%PDF-1.4 fake tampered bytes")
            with self.assertRaises(CanonicalVerificationError):
                PortableCanonicalVerifier(canonical_pdf_path=fake).verify_source_hash()

    def test_positive_canonical_pdf_and_authority_declaration_verification(self) -> None:
        pdf_path = os.environ.get("OIS_CANONICAL_PDF_PATH")
        decl_path = os.environ.get("OIS_AUTHORITY_DECLARATION_PATH")
        if not pdf_path or not decl_path or not Path(pdf_path).exists() or not Path(decl_path).exists():
            self.skipTest("BLOCKED: OIS_CANONICAL_PDF_PATH and OIS_AUTHORITY_DECLARATION_PATH must be provided for positive canonical verification.")

        verifier = PortableCanonicalVerifier(
            canonical_pdf_path=pdf_path,
            authority_declaration_path=decl_path,
        )
        actual_sha = verifier.verify_source_hash()
        self.assertEqual(actual_sha, CANONICAL_OIS_V5_PDF_SHA256)

        decl_res = verifier.verify_authority_declaration()
        self.assertTrue(decl_res["valid"])
        self.assertEqual(decl_res["declaration_sha256"], CANONICAL_AUTHORITY_DECLARATION_SHA256)
        self.assertTrue(decl_res["references_canonical_pdf_sha256"])

        reqs = verifier.extract_requirements(max_excerpt_chars=320)
        self.assertEqual(len(reqs), 146)

        # Verify key governance requirements exist and contain substantive excerpts
        for rid in ["OIS5-01-007", "OIS5-01-010", "OIS5-02-001", "OIS5-05-007", "OIS5-06-005", "OIS5-07-001"]:
            self.assertIn(rid, reqs)
            self.assertGreater(len(reqs[rid]["excerpt"]), 40)


if __name__ == "__main__":
    unittest.main(verbosity=2)
