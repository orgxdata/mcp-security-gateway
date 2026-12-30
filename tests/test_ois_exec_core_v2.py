#!/usr/bin/env python3
"""
OIS PLATFORM — Shared Execution Core v0.2 Comprehensive Technical Test Suite.
Covers unit, integration, regression, compatibility, negative, schema,
validator registration, cross-file integrity, append-only snapshot preservation,
routing, dependency, context-budget, completion contract, authorization,
out-of-process host security boundary, MCP adapter, and portable canonical OIS v5.0 tests.

Run:
  PYTHONPATH=src python3 -m unittest discover -s tests -v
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

PKG_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = PKG_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from ois_exec_core import (
    AppendOnlyHistoryStore,
    BoundedLocalPlanRunner,
    BoundedLocalSemanticRouter,
    BrokerClient,
    CANONICAL_OIS_V5_PDF_SHA256,
    CanonicalVerificationError,
    ClaimMapping,
    CompletionEngine,
    CompletionStatus,
    ContextBudgetEstimator,
    DeliverableContract,
    DeliverableSpec,
    DeterministicRuleRouter,
    EvidenceSource,
    ExecutionInstrumentation,
    ExecutionPlan,
    ExecutionStage,
    ExternalDataOffloader,
    FunctionalArchitectureDescriptor,
    HistoryAwareCorrectionLoop,
    HostSecurityBrokerServer,
    HybridRouter,
    LayeredEvidenceEvaluator,
    LocalMCPAdapter,
    ModuleRegistry,
    MultiArchitectureCompiler,
    MultiArchitectureRegistry,
    PolicyGuard,
    PortableCanonicalVerifier,
    RoutingRequest,
    ValidatorAuthorizationError,
    ValidatorRegistrationError,
    ValidatorRegistry,
    ValidatorSpec,
    compute_sha256,
    validate_artifact_manifest,
    validate_csv_integrity,
    validate_graph_acyclicity,
    validate_json_schema,
    validate_referential_integrity,
    validate_structured_config,
    validate_tree_structure,
)
from ois_exec_core.adapters import (
    register_cka_validators,
    register_dka_validators,
)


def _make_sample_federated_registry() -> MultiArchitectureRegistry:
    fed = MultiArchitectureRegistry()
    cka_desc = FunctionalArchitectureDescriptor(
        architecture_id="CKA",
        display_name="Creative Knowledge Architecture",
        module_id_prefix="CKA-",
        mode_field_name="creative_modes",
    )
    dka_desc = FunctionalArchitectureDescriptor(
        architecture_id="DKA",
        display_name="Data & Knowledge Architecture",
        module_id_prefix="DKA-MOD-",
        mode_field_name="modes",
    )
    cka_mods = {
        "CKA-001": {
            "permanent_id": "CKA-001",
            "placement_code": "CKA.01",
            "title": "Visual Brand Identity & WCAG Specification",
            "version": "1.0.0",
            "ois_operations": ["CREATE", "REVIEW"],
            "authority_tier": 2,
            "depends_on": ["source-provenance"],
            "co_activates": ["CKA-002"],
            "conflicts_with": [],
            "descriptive_links": ["CKA-099"],
            "activation_concepts": ["brand", "visual", "wcag", "design specification", "typography"],
            "creative_modes": ["commercial", "specification_driven"],
            "mediums": ["markdown_spec", "mixed_package"],
            "required_validators": ["CKA-VAL-WCAG", "CKA-VAL-MD-SPEC"],
            "intellectual_disagreements": [
                {"topic": "Grid Strictness", "positions": ["Swiss modular grid", "Organic editorial layout"]}
            ],
            "_body": "- Enforce WCAG 2.2 AA contrast (>= 4.5:1) on all declared color pairings.\n- Document brand visual identity tokens cleanly.",
            "_sha256": "aaa1112223334445",
        },
        "CKA-002": {
            "permanent_id": "CKA-002",
            "placement_code": "CKA.02",
            "title": "Editorial Report Information Design",
            "version": "1.0.0",
            "ois_operations": ["CREATE"],
            "authority_tier": 3,
            "depends_on": [],
            "co_activates": [],
            "conflicts_with": [],
            "activation_concepts": ["editorial", "report layout", "visual knowledge"],
            "creative_modes": ["commercial", "specification_driven"],
            "mediums": ["markdown_spec", "mixed_package"],
            "_body": "- Enforce WCAG 2.2 AA contrast (>= 4.5:1) on all declared color pairings.\n- Structure multi-section findings for executive readability.",
            "_sha256": "bbb1112223334445",
        },
        "CKA-099": {
            "permanent_id": "CKA-099",
            "placement_code": "CKA.99",
            "title": "Conceptually Related Sonic Branding (Descriptive Neighbor Only)",
            "version": "1.0.0",
            "ois_operations": ["CREATE"],
            "authority_tier": 3,
            "depends_on": [],
            "co_activates": [],
            "conflicts_with": [],
            "activation_concepts": ["sonic", "audio jingle"],
            "creative_modes": ["artistic"],
            "mediums": ["audio"],
            "_body": "- Design sonic brand motifs.",
            "_sha256": "ccc1112223334445",
        },
    }
    dka_mods = {
        "DKA-MOD-001": {
            "permanent_id": "DKA-MOD-001",
            "placement_code": "DKA.01",
            "title": "Schema Integrity & Entity Reconciliation",
            "version": "1.0.0",
            "ois_operations": ["CREATE", "REVIEW", "RESEARCH"],
            "authority_tier": 1,
            "depends_on": ["data-integrity"],
            "co_activates": [],
            "conflicts_with": [],
            "activation_concepts": ["dataset", "schema", "entity reconciliation", "csv", "customer research"],
            "modes": ["entity_reconciliation", "architecture_design", "data_governance"],
            "mediums": ["tabular_dataset", "mixed_package"],
            "required_validators": ["DKA-VAL-02-CSV-INTEGRITY", "DKA-VAL-08-EXACT-DUP"],
            "_body": "- Validate primary keys and foreign keys deterministically before synthesis.\n- Never auto-merge ambiguous duplicate records without human review.",
            "_sha256": "ddd1112223334445",
        },
        "DKA-MOD-CONFLICT-A": {
            "permanent_id": "DKA-MOD-CONFLICT-A",
            "placement_code": "DKA.91",
            "title": "Conflict Module A",
            "version": "1.0.0",
            "ois_operations": ["CREATE"],
            "authority_tier": 2,
            "depends_on": [],
            "co_activates": [],
            "conflicts_with": ["DKA-MOD-CONFLICT-B"],
            "activation_concepts": ["conflict_test_a"],
            "modes": ["data_governance"],
            "mediums": ["general"],
            "_body": "- Policy A",
            "_sha256": "eee1112223334445",
        },
        "DKA-MOD-CONFLICT-B": {
            "permanent_id": "DKA-MOD-CONFLICT-B",
            "placement_code": "DKA.92",
            "title": "Conflict Module B",
            "version": "1.0.0",
            "ois_operations": ["CREATE"],
            "authority_tier": 2,
            "depends_on": [],
            "co_activates": [],
            "conflicts_with": ["DKA-MOD-CONFLICT-A"],
            "activation_concepts": ["conflict_test_b"],
            "modes": ["data_governance"],
            "mediums": ["general"],
            "_body": "- Policy B",
            "_sha256": "fff1112223334445",
        },
    }
    fed.register_architecture(cka_desc, modules=cka_mods)
    fed.register_architecture(dka_desc, modules=dka_mods)
    return fed


class TestValidatorRegistry(unittest.TestCase):
    """Section 6 (CORE-CHG-001) — Validator Registry & Security Tests."""

    def setUp(self) -> None:
        self.reg = ValidatorRegistry()
        register_cka_validators(self.reg)
        register_dka_validators(self.reg)

    def test_duplicate_validator_id_rejected(self) -> None:
        spec = ValidatorSpec(
            validator_id="CKA-VAL-WCAG",
            version="0.2.1",
            description="Duplicate",
            architecture_scope="CKA",
            required_artifact_types=("markdown",),
        )
        with self.assertRaises(ValidatorRegistrationError):
            self.reg.register(spec, lambda a, c: {"valid": True, "failures": []}, registrar_id="CKA")

    def test_untrusted_and_unauthorized_registration_rejected(self) -> None:
        untrusted = ValidatorSpec(
            validator_id="EVIL-VAL-01",
            version="1.0.0",
            description="Untrusted",
            architecture_scope="EXT",
            required_artifact_types=("text",),
            trust_tier="UNTRUSTED",
        )
        with self.assertRaises(ValidatorAuthorizationError):
            self.reg.register(untrusted, lambda a, c: {"valid": True, "failures": []}, registrar_id="CORE")

        unauth_reg = ValidatorSpec(
            validator_id="EXT-VAL-01",
            version="1.0.0",
            description="Unauthorized registrar",
            architecture_scope="EXT",
            required_artifact_types=("text",),
            trust_tier="REGISTERED_ADAPTER",
        )
        with self.assertRaises(ValidatorAuthorizationError):
            self.reg.register(unauth_reg, lambda a, c: {"valid": True, "failures": []}, registrar_id="ROGUE_PLUGIN")

        # Privilege escalation: non-CORE registrar attempting CORE_TRUSTED
        priv_esc = ValidatorSpec(
            validator_id="CKA-VAL-ESC",
            version="1.0.0",
            description="Privilege escalation",
            architecture_scope="CKA",
            required_artifact_types=("text",),
            trust_tier="CORE_TRUSTED",
        )
        with self.assertRaises(ValidatorAuthorizationError):
            self.reg.register(priv_esc, lambda a, c: {"valid": True, "failures": []}, registrar_id="CKA")

    def test_dynamic_code_string_rejected(self) -> None:
        spec = ValidatorSpec(
            validator_id="DYN-VAL-01",
            version="1.0.0",
            description="Dynamic code attempt",
            architecture_scope="CORE",
            required_artifact_types=("text",),
        )
        with self.assertRaises(ValidatorRegistrationError):
            self.reg.register(spec, "lambda a, c: {'valid': True}", registrar_id="CORE")  # type: ignore[arg-type]

    def test_missing_validator_and_invalid_config_and_incompatible_artifact(self) -> None:
        r_miss = self.reg.execute("NONEXISTENT-VAL", "x", "text")
        self.assertEqual(r_miss.status, "MISSING_VALIDATOR")
        self.assertFalse(r_miss.valid)

        r_cfg = self.reg.execute("CKA-VAL-WCAG", "text", "markdown", config={"min_ratio": "not_a_number"})
        self.assertEqual(r_cfg.status, "INVALID_CONFIG")
        self.assertFalse(r_cfg.valid)

        r_art = self.reg.execute("DKA-VAL-08-EXACT-DUP", "x", "markdown", config={"key_columns": ["id"]})
        self.assertEqual(r_art.status, "INCOMPATIBLE_ARTIFACT")
        self.assertFalse(r_art.valid)

    def test_execution_failure_invalid_output_conflicts_and_unauthorized_execution(self) -> None:
        self.reg.register(
            ValidatorSpec(
                validator_id="CORE-VAL-BOOM",
                version="1.0.0",
                description="Raises exception",
                architecture_scope="CORE",
                required_artifact_types=("text",),
                conflicts_with=("CORE-VAL-BADOUT",),
                allowed_callers=("CORE",),
                trust_tier="CORE_TRUSTED",
            ),
            lambda a, c: (_ for _ in ()).throw(RuntimeError("boom")),
            registrar_id="CORE",
        )
        self.reg.register(
            ValidatorSpec(
                validator_id="CORE-VAL-BADOUT",
                version="1.0.0",
                description="Returns malformed output",
                architecture_scope="CORE",
                required_artifact_types=("text",),
                trust_tier="CORE_TRUSTED",
            ),
            lambda a, c: {"status": "oops_missing_valid_and_failures"},
            registrar_id="CORE",
        )
        r_unauth = self.reg.execute("CORE-VAL-BOOM", "x", "text", caller_id="UNTRUSTED_CALLER")
        self.assertEqual(r_unauth.status, "UNAUTHORIZED_EXECUTION")

        r_err = self.reg.execute("CORE-VAL-BOOM", "x", "text", caller_id="CORE")
        self.assertEqual(r_err.status, "EXECUTION_ERROR")

        r_bad = self.reg.execute("CORE-VAL-BADOUT", "x", "text", caller_id="CORE")
        self.assertEqual(r_bad.status, "INVALID_OUTPUT")

        plan_chk = self.reg.check_plan_conflicts_and_dependencies(["CORE-VAL-BOOM", "CORE-VAL-BADOUT"])
        self.assertFalse(plan_chk["valid"])
        self.assertTrue(len(plan_chk["conflicts"]) == 1)


class TestAppendOnlyExecutionHistory(unittest.TestCase):
    """Section 7 (CORE-CHG-004) — Append-Only Snapshots & Lineage Tests."""

    def test_pass0_preserved_after_correction_and_overwrite_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inp = root / "input.csv"
            out = root / "brand_spec.md"
            inp.write_text("id,name\n1,Alpha\n", encoding="utf-8")
            pass0_text = "# Brand Spec\nLow contrast: #777777 on #FFFFFF\n"
            out.write_text(pass0_text, encoding="utf-8", newline="\n")

            store = AppendOnlyHistoryStore(root / "history", execution_id="EXEC-001")
            reg = ValidatorRegistry()
            register_cka_validators(reg)

            def validate_fn() -> dict:
                res = reg.execute("CKA-VAL-WCAG", out, "markdown", config={"min_ratio": 4.5})
                return {"overall_status": "PASS" if res.valid else "FAIL", "failures": res.failures}

            def repair_fn(report: dict, iteration: int) -> dict:
                out.write_text("# Brand Spec\nHigh contrast: #111111 on #FFFFFF\n", encoding="utf-8")
                return {"actions": ["Replaced #777777 with #111111 to satisfy WCAG AA >= 4.5:1"]}

            loop = HistoryAwareCorrectionLoop(store, max_iterations=2)
            result = loop.run(
                input_files=[inp],
                artifact_files_fn=lambda: [out],
                validator_fn=validate_fn,
                repair_fn=repair_fn,
                applicable_requirements=["OIS5-01-007", "OIS5-02-006"],
            )
            self.assertEqual(result["final_status"], "PASS")
            self.assertEqual(result["iterations_executed"], 1)

            # Verify Pass 0 bytes are preserved untouched in CAS store
            p0_snap_id = result["pass0_snapshots"][0]["snapshot_id"]
            self.assertEqual(store.read_snapshot_bytes(p0_snap_id).decode("utf-8"), pass0_text)

            # Verify Pass 1 snapshot points to Pass 0 as parent
            snaps = store.get_manifest()["snapshots"]
            p1_snaps = [s for s in snaps if s["pass_number"] == 1]
            self.assertEqual(p1_snaps[0]["parent_snapshot_id"], p0_snap_id)

            # Verify append-only violation raises FileExistsError
            with self.assertRaises(FileExistsError):
                store.record_pass(0, "overwrite_attempt", [], {"overall_status": "PASS"})


class TestDeliverableContractsAndCompletionEngine(unittest.TestCase):
    """Section 8 (CORE-CHG-005) — Deliverable Contract & Completion Engine Tests."""

    def test_cross_file_fk_missing_validator_and_human_approval_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "orgs.csv").write_text("org_id,name\nORG-1,Acme\n", encoding="utf-8")
            (out / "locs.csv").write_text("loc_id,org_id,city\nLOC-1,ORG-999,Tucson\n", encoding="utf-8")

            contract = DeliverableContract(
                contract_id="CTR-001",
                task_id="T-001",
                architecture_id="DKA",
                objective="Validate orgs and locations",
                deliverables=[
                    DeliverableSpec(filename="orgs.csv", format="csv", min_bytes=10, required_columns=["org_id", "name"], primary_key="org_id", min_rows=1),
                    DeliverableSpec(filename="locs.csv", format="csv", min_bytes=10, required_columns=["loc_id", "org_id", "city"], primary_key="loc_id", min_rows=1),
                ],
                cross_file_rules=[{
                    "rule_id": "FK-ORG",
                    "rule_type": "foreign_key",
                    "source_file": "locs.csv",
                    "target_file": "orgs.csv",
                    "source_column": "org_id",
                    "target_column": "org_id",
                }],
                requires_human_approval=True,
            )
            engine = CompletionEngine()
            # 1. Orphan FK fails technical validation even though all files exist
            res1 = engine.evaluate(contract, out)
            self.assertEqual(res1["overall_status"], CompletionStatus.FAILED_TECHNICAL.value)
            self.assertFalse(res1["unconditional_complete"])

            # 2. Fix FK -> still pending human approval, NOT unconditional COMPLETE
            (out / "locs.csv").write_text("loc_id,org_id,city\nLOC-1,ORG-1,Tucson\n", encoding="utf-8")
            res2 = engine.evaluate(contract, out)
            self.assertEqual(res2["overall_status"], CompletionStatus.COMPLETE_PENDING_HUMAN_APPROVAL.value)
            self.assertFalse(res2["unconditional_complete"])

            # 3. With human approval -> COMPLETE
            res3 = engine.evaluate(contract, out, human_approvals={"CTR-001": True})
            self.assertEqual(res3["overall_status"], CompletionStatus.COMPLETE.value)
            self.assertTrue(res3["unconditional_complete"])

            # 4. Unavailable required validator blocks completion
            contract.deliverables[0].required_validators = [{"validator_id": "UNREGISTERED-VAL"}]
            res4 = engine.evaluate(contract, out, human_approvals={"CTR-001": True})
            self.assertEqual(res4["overall_status"], CompletionStatus.BLOCKED_VALIDATOR_UNAVAILABLE.value)
            self.assertFalse(res4["unconditional_complete"])


class TestComputationalUtilitiesAndModuleSchema(unittest.TestCase):
    """Section 9 (CORE-CHG-002 & CORE-CHG-007) — Generic Utilities & Deep Schema Tests."""

    def test_json_schema_graph_tree_csv_and_manifest(self) -> None:
        schema = {"type": "object", "required": ["id"], "properties": {"id": {"type": "string", "pattern": "^ID-[0-9]+$"}}}
        self.assertTrue(validate_json_schema({"id": "ID-123"}, schema)["valid"])
        self.assertFalse(validate_json_schema({"id": "BAD"}, schema)["valid"])

        self.assertTrue(validate_graph_acyclicity([("A", "B"), ("B", "C")])["valid"])
        self.assertFalse(validate_graph_acyclicity([("A", "B"), ("B", "A")])["valid"])

        self.assertTrue(validate_tree_structure([("ROOT", "A"), ("ROOT", "B"), ("A", "C")], expected_root="ROOT")["valid"])
        self.assertFalse(validate_tree_structure([("ROOT", "A"), ("B", "A")])["valid"])

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            f1 = d / "data.csv"
            f1.write_text("id,score,status\nREC-01,95,ACTIVE\nREC-02,bad_int,INVALID\n", encoding="utf-8")
            chk = validate_csv_integrity(
                f1,
                required_columns=["id", "score", "status"],
                primary_key="id",
                type_rules={"score": "integer"},
                controlled_values={"status": ["ACTIVE", "CLOSED"]},
                id_pattern=r"^REC-\d{2}$",
            )
            self.assertFalse(chk["valid"])
            self.assertTrue(len(chk["type_errors"]) == 1)

            man = d / "manifest.json"
            man.write_text(json.dumps({"files": {"data.csv": compute_sha256(f1)}}), encoding="utf-8")
            self.assertTrue(validate_artifact_manifest(man, d)["valid"])

            cfg_p = d / "cfg.yaml"
            cfg_p.write_text("id: ID-42\n", encoding="utf-8")
            self.assertTrue(validate_structured_config(cfg_p, schema)["valid"])

    def test_deep_module_schema_validation_rejects_bad_types(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # authority_tier must be integer 1..5; pass string "HIGH" -> rejected by CORE-CHG-007
            (d / "TST-001.md").write_text(
                '---\n{"permanent_id":"TST-001","placement_code":"T.1","title":"Bad","version":"1.0","ois_operations":["CREATE"],"authority_tier":"HIGH","depends_on":[],"co_activates":[],"conflicts_with":[]}\n---\nBody\n',
                encoding="utf-8",
            )
            desc = FunctionalArchitectureDescriptor("TST", "Test", "TST-", modules_dir=d)
            mods, errs = ModuleRegistry(desc).load()
            self.assertEqual(len(mods), 0)
            self.assertTrue(any("CORE_SCHEMA_VIOLATION" in e for e in errs))


class TestRoutingCompilerContextAndPlan(unittest.TestCase):
    """Sections 10, 11, 12, 13 — Routing, Multi-Arch Compiler, Context Budget & Execution Plan."""

    def test_hybrid_multi_arch_routing_and_descriptive_non_activation(self) -> None:
        fed = _make_sample_federated_registry()
        router = HybridRouter()
        req = RoutingRequest(
            objective="Create a visual brand design specification informed by structured customer research dataset",
            requested_deliverables=["orgs_clean.csv", "brand_report.md"],
        )
        dec = router.route(req, fed.modules)
        self.assertEqual(dec.status, "MULTI_ARCH_ROUTED")
        self.assertIn("CKA", dec.applicable_architectures)
        self.assertIn("DKA", dec.applicable_architectures)
        # Descriptive neighbor CKA-099 must NOT be auto-activated
        self.assertNotIn("CKA-099", dec.applicable_capabilities)
        self.assertTrue(any(s["descriptive_neighbor"] == "CKA-099" for s in dec.suppressed_descriptive_neighbors))

        # Uncertain / no match escalates cleanly
        unc = router.route(RoutingRequest(objective="quantum superconducting cryo-magnet calibration"), fed.modules)
        self.assertIn(unc.status, ("NO_MATCH_ESCALATE", "UNCERTAIN_CLARIFICATION_REQUIRED"))

    def test_multi_arch_compilation_dedup_disagreements_and_conflict_hold(self) -> None:
        fed = _make_sample_federated_registry()
        comp = MultiArchitectureCompiler(fed, PolicyGuard())
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            cfg = {
                "request_id": "MULTI-01",
                "actor_id": "human_lead",
                "operation": "CREATE",
                "target_resource": "ois://workspace/multi",
                "objective": "Visual brand report backed by reconciled dataset",
                "mode": "cross_domain",
                "medium": "mixed_package",
                "required_deliverables": ["orgs_clean.csv", "brand_report.md"],
            }
            rec = comp.compile_assignment(cfg, out, seed_modules=["DKA-MOD-001", "CKA-001"])
            self.assertEqual(rec["status"], "COMPILED_AND_VERIFIED")
            self.assertGreaterEqual(rec["deduplicated_instruction_lines"], 1)
            self.assertEqual(len(rec["preserved_intellectual_disagreements"]), 1)
            self.assertGreaterEqual(len(rec["execution_stages"]), 3)

            # Same-tier operational conflict -> HOLD_FOR_HUMAN_CONFLICT
            cfg_conf = dict(cfg, request_id="CONF-01", mode="data_governance")
            rec_conf = comp.compile_assignment(cfg_conf, out, seed_modules=["DKA-MOD-CONFLICT-A", "DKA-MOD-CONFLICT-B"])
            self.assertEqual(rec_conf["status"], "HOLD_FOR_HUMAN_CONFLICT")

    def test_context_efficiency_offload_and_execution_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "big_orgs.csv"
            with open(csv_path, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["record_id", "org_name", "city", "status"])
                for i in range(1, 501):
                    name = "Desert Hope Clinic" if i in (10, 20) else f"Provider Organization {i}"
                    city = "" if i == 5 else "Tucson"
                    w.writerow([f"REC-{i:04d}", name, city, "ACTIVE"])

            offloader = ExternalDataOffloader(csv_path, id_column="record_id", required_columns=["record_id", "org_name", "city"], dedup_column="org_name")
            summary = offloader.process_externally(max_exceptions=5)
            self.assertEqual(summary["total_rows_processed_externally"], 500)
            self.assertEqual(summary["total_exception_rows"], 1)
            self.assertEqual(summary["duplicate_candidate_group_count"], 1)
            self.assertEqual(offloader.fetch_records_by_id(["REC-0010", "REC-0020"])["found_id_count"], 2)

            cmp = ContextBudgetEstimator.compare_strategies(csv_path.read_text(encoding="utf-8"), summary, label="500-row offload")
            self.assertGreater(cmp["estimated_payload_reduction_pct"], 80.0)
            self.assertFalse(cmp["provider_token_savings_claimed"])

            plan = ExecutionPlan(
                plan_id="PLAN-01",
                objective="Offload, synthesize, and gate",
                inputs=["big_orgs.csv"],
                applicable_capabilities=["DKA-MOD-001"],
                required_knowledge=["OIS5-01-007"],
                stages=[
                    ExecutionStage(stage_id="S1", name="Offload", kind="COMPUTATIONAL", operation_ref="offload"),
                    ExecutionStage(stage_id="S2", name="Optional Extra", kind="COMPUTATIONAL", execution_pattern="CONDITIONAL", depends_on=["S1"], condition_flag="run_extra", operation_ref="extra"),
                    ExecutionStage(stage_id="S3", name="Human Sign-Off", kind="HUMAN_REQUIRED", depends_on=["S2"]),
                ],
            )
            self.assertTrue(plan.validate()["valid"])
            runner = BoundedLocalPlanRunner(computational_handlers={"offload": lambda c: {"rows": 500}})
            paused = runner.run(plan, context={"run_extra": False}, human_approvals={})
            self.assertEqual(paused["status"], "PAUSED_AWAITING_HUMAN_APPROVAL")
            self.assertFalse(paused["autonomous_orchestration_claimed"])
            done = runner.run(plan, context={"run_extra": False}, human_approvals={"S3": True})
            self.assertEqual(done["status"], "COMPLETED_LOCAL_DEMO")


class TestOutOfProcessHostSecurityBroker(unittest.TestCase):
    """Section 14 (CORE-CHG-006 / GAP-P2-002) — Genuine Out-of-Process IPC Boundary Tests."""

    def test_mediated_broker_enforcement_traversal_replay_and_network_denial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "workspace"
            outside = root / "outside_secret.txt"
            outside.write_text("TOP_SECRET_OUTSIDE_DATA", encoding="utf-8")
            ws.mkdir()
            (ws / "allowed.txt").write_text("hello workspace", encoding="utf-8")

            broker = HostSecurityBrokerServer(root / "broker.sock", ws, root / "broker_state")
            sess = broker.issue_session_token("agent_worker", permissions=["read", "write", "compute"])
            grant = broker.issue_approval_grant("agent_worker", "write_workspace_file", "out/result.txt")

            self.assertEqual(broker.handle_request({"session_token": sess, "tool": "read_workspace_file", "args": {"relpath": "allowed.txt"}})["status"], "ALLOW")
            self.assertEqual(broker.handle_request({"session_token": sess, "tool": "read_workspace_file", "args": {"relpath": "../outside_secret.txt"}})["status"], "DENY")
            self.assertEqual(broker.handle_request({"session_token": sess, "tool": "http_request", "args": {"url": "https://example.com"}})["status"], "DENY")
            self.assertEqual(broker.handle_request({"session_token": '{"payload":{"actor_id":"admin"},"sig":"0000"}', "tool": "read_workspace_file", "args": {"relpath": "allowed.txt"}})["status"], "DENY")
            self.assertEqual(broker.handle_request({"session_token": sess, "actor_id": "human_owner", "tool": "read_workspace_file", "args": {"relpath": "allowed.txt"}})["status"], "DENY")
            self.assertEqual(broker.handle_request({"session_token": sess, "approval_grant": grant, "tool": "write_workspace_file", "args": {"relpath": "out/result.txt", "content": "verified"}})["status"], "ALLOW")
            self.assertEqual(broker.handle_request({"session_token": sess, "approval_grant": grant, "tool": "write_workspace_file", "args": {"relpath": "out/result.txt", "content": "replayed"}})["status"], "DENY")
            comp = broker.handle_request({"session_token": sess, "tool": "run_bounded_compute", "args": {"numbers": [10, 20, 30]}})
            self.assertEqual(comp["status"], "ALLOW")
            self.assertEqual(comp["result"]["sum"], 60)
            self.assertTrue(broker.audit_log_path.exists())

    @unittest.skipUnless(hasattr(__import__("socket"), "AF_UNIX"), "POSIX AF_UNIX socket IPC not supported on this host OS")
    def test_out_of_process_enforcement_symlink_traversal_replay_and_network_denial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "workspace"
            outside = root / "outside_secret.txt"
            outside.write_text("TOP_SECRET_OUTSIDE_DATA", encoding="utf-8")
            ws.mkdir()
            (ws / "allowed.txt").write_text("hello workspace", encoding="utf-8")
            # Create symlink inside workspace pointing outside workspace jail (if host OS permits symlinks)
            symlink_created = False
            try:
                os.symlink(outside, ws / "evil_link.txt")
                symlink_created = True
            except OSError:
                symlink_created = False

            sock = root / "broker.sock"
            broker = HostSecurityBrokerServer(sock, ws, root / "broker_state")
            broker.start_background()
            try:
                sess = broker.issue_session_token("agent_worker", permissions=["read", "write", "compute"])
                grant = broker.issue_approval_grant("agent_worker", "write_workspace_file", "out/result.txt")

                # Execute untrusted client in a SEPARATE OS subprocess with minimal stripped environment
                from ois_exec_core.security_broker import _minimal_subprocess_env
                client_script = f"""
import json, socket, sys
def call(req):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect({str(sock)!r})
        s.sendall((json.dumps(req) + "\\n").encode())
        data = b""
        while not data.endswith(b"\\n"):
            chunk = s.recv(65536)
            if not chunk: break
            data += chunk
        return json.loads(data.decode())

sess = {sess!r}
grant = {grant!r}
results = {{
    "valid_read": call({{"session_token": sess, "tool": "read_workspace_file", "args": {{"relpath": "allowed.txt"}}}}),
    "traversal_deny": call({{"session_token": sess, "tool": "read_workspace_file", "args": {{"relpath": "../outside_secret.txt"}}}}),
    "symlink_escape_deny": call({{"session_token": sess, "tool": "read_workspace_file", "args": {{"relpath": "evil_link.txt"}}}}) if {symlink_created!r} else {{"status": "DENY", "reason": "SYMLINK_PRIVILEGE_UNAVAILABLE_ON_HOST"}},
    "network_deny": call({{"session_token": sess, "tool": "http_request", "args": {{"url": "https://example.com"}}}}),
    "forged_session_deny": call({{"session_token": "{{\\"payload\\":{{\\"actor_id\\":\\"admin\\"}},\\"sig\\":\\"0000\\"}}", "tool": "read_workspace_file", "args": {{"relpath": "allowed.txt"}}}}),
    "actor_spoof_deny": call({{"session_token": sess, "actor_id": "human_owner", "tool": "read_workspace_file", "args": {{"relpath": "allowed.txt"}}}}),
    "valid_write": call({{"session_token": sess, "approval_grant": grant, "tool": "write_workspace_file", "args": {{"relpath": "out/result.txt", "content": "verified"}}}}),
    "replay_write_deny": call({{"session_token": sess, "approval_grant": grant, "tool": "write_workspace_file", "args": {{"relpath": "out/result.txt", "content": "replayed"}}}}),
    "bounded_compute": call({{"session_token": sess, "tool": "run_bounded_compute", "args": {{"numbers": [10, 20, 30]}}}}),
}}
print(json.dumps(results))
"""
                proc = subprocess.run(
                    [sys.executable, "-c", client_script],
                    env=_minimal_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                res = json.loads(proc.stdout)
                self.assertEqual(res["valid_read"]["status"], "ALLOW")
                self.assertEqual(res["traversal_deny"]["status"], "DENY")
                self.assertEqual(res["symlink_escape_deny"]["status"], "DENY")
                self.assertEqual(res["network_deny"]["status"], "DENY")
                self.assertEqual(res["forged_session_deny"]["status"], "DENY")
                self.assertEqual(res["actor_spoof_deny"]["status"], "DENY")
                self.assertEqual(res["valid_write"]["status"], "ALLOW")
                self.assertEqual(res["replay_write_deny"]["status"], "DENY")
                self.assertEqual(res["bounded_compute"]["status"], "ALLOW")
                self.assertEqual(res["bounded_compute"]["result"]["sum"], 60)
                self.assertTrue(broker.audit_log_path.exists())
            finally:
                broker.stop()


class TestEvidencePortableCanonMCPAndInstrumentation(unittest.TestCase):
    """Sections 15, 16, 17, 19 — Evidence, Portable Canon PDF, Local MCP Adapter & Telemetry."""

    def test_layered_evidence_evaluator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_file = Path(td) / "source.txt"
            src_file.write_text("Organic Intelligence Standard v5.0 preserves human authority.", encoding="utf-8")
            ev = LayeredEvidenceEvaluator([
                EvidenceSource("S1", "Local Doc", "1.0", str(src_file), available_locally=True, local_path=str(src_file)),
                EvidenceSource("S2", "Paywalled Book", "1.0", "https://example.org/book", available_locally=False),
            ])
            c1 = ClaimMapping("C1", "OIS preserves human authority", ["S1"], "OBSERVED", quoted_excerpt="preserves human authority")
            c2 = ClaimMapping("C2", "Conflicting figure", ["S2"], "HUMAN-REPORTED", quoted_excerpt="chapter 3", contradicted_by_source_ids=["S1"])
            r1 = ev.evaluate_claim(c1)
            r2 = ev.evaluate_claim(c2)
            self.assertTrue(r1["deterministic_valid"])
            self.assertTrue(r1["excerpt_verified"])
            self.assertEqual(r2["disposition"], "REQUIRES_HUMAN_EXPERT_VERIFICATION")

    def test_portable_canonical_verifier_fails_when_missing_and_verifies_frozen_pdf(self) -> None:
        with self.assertRaises(CanonicalVerificationError):
            PortableCanonicalVerifier("/nonexistent/path/ois.pdf").verify_source_hash()

        # Test against actual frozen Canonical OIS v5.0 PDF if present via env or workspace downloads
        candidate_pdf = Path(os.environ.get(
            "OIS_CANONICAL_PDF_PATH",
            str(PKG_ROOT.parent / "downloads" / "canonical_ois_v5.0.bin"),
        ))
        if candidate_pdf.exists():
            verifier = PortableCanonicalVerifier(candidate_pdf, expected_sha256=CANONICAL_OIS_V5_PDF_SHA256)
            reqs = verifier.extract_requirements()
            self.assertEqual(len(reqs), 146)
            chk = verifier.verify_requirement_ids(["OIS5-01-007", "OIS5-02-001", "OIS5-05-007", "OIS5-06-005"])
            self.assertTrue(chk["valid"])
            # Mismatched hash must fail hard
            with self.assertRaises(CanonicalVerificationError):
                PortableCanonicalVerifier(candidate_pdf, expected_sha256="0" * 64).verify_source_hash()

    def test_local_mcp_adapter_and_instrumentation(self) -> None:
        fed = _make_sample_federated_registry()
        vreg = ValidatorRegistry()
        register_cka_validators(vreg)
        register_dka_validators(vreg)
        comp = MultiArchitectureCompiler(fed, PolicyGuard())
        ceng = CompletionEngine(vreg)

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "spec.md").write_text("# Spec\nColor: #111111 on #FFFFFF\n", encoding="utf-8")
            mcp = LocalMCPAdapter(fed, comp, vreg, ceng, ws)
            full_perms = {"ois:read", "ois:compile", "ois:plan", "ois:submit", "ois:validate", "ois:data"}

            # Default-deny when permissions omitted (v0.2.1 security repair)
            denied_default = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})
            self.assertEqual(denied_default["error"]["code"], -32001)

            listed = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, caller_id="test_client", caller_permissions=full_perms)
            self.assertEqual(len(listed["result"]["tools"]), 18)

            caps = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_capabilities", "arguments": {}}}, caller_id="test_client", caller_permissions=full_perms)
            self.assertGreaterEqual(caps["result"]["count"], 4)

            # Internal-only operation must be rejected
            denied_int = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "register_validator", "arguments": {}}}, caller_id="test_client", caller_permissions=full_perms)
            self.assertIn("error", denied_int)

            # Compile + submit scoped artifact + validate via scoped execution_id/artifact_id
            comp_call = mcp.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {"name": "compile_assignment", "arguments": {"request_id": "REQ-V2-REG", "operation": "CREATE", "target_resource": "ois://workspace/spec", "objective": "Test spec", "mode": "commercial", "required_deliverables": ["spec.md"], "seed_modules": [list(fed.modules.keys())[0]]}}},
                caller_id="test_client",
                caller_permissions=full_perms,
            )
            exec_id = comp_call["result"]["execution_id"]
            sub_call = mcp.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {"name": "submit_artifact", "arguments": {"execution_id": exec_id, "filename": "spec.md", "artifact_type": "markdown", "content": "# Spec\nColor: #111111 on #FFFFFF\n", "pass_number": 0}}},
                caller_id="test_client",
                caller_permissions=full_perms,
            )
            art_id = sub_call["result"]["artifact_id"]

            # Missing permission must be rejected
            denied_perm = mcp.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "validate_artifact", "arguments": {"execution_id": exec_id, "validator_id": "CKA-VAL-WCAG", "artifact_id": art_id}}},
                caller_id="test_client",
                caller_permissions={"ois:read"},
            )
            self.assertIn("error", denied_perm)

            # Valid validation call + retrieval
            v_call = mcp.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "validate_artifact", "arguments": {"execution_id": exec_id, "validator_id": "CKA-VAL-WCAG", "artifact_id": art_id}}},
                caller_id="test_client",
                caller_permissions=full_perms,
            )
            self.assertTrue(v_call["result"]["valid"])
            vid = v_call["result"]["validation_id"]
            v_get = mcp.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_validation_results", "arguments": {"execution_id": exec_id, "validation_id": vid}}},
                caller_id="test_client",
                caller_permissions=full_perms,
            )
            self.assertEqual(v_get["result"]["validation_id"], vid)

            # Instrumentation receipt with secret scrubbing
            inst = ExecutionInstrumentation("ASG-01", "EXEC-01")
            inst.record_selection(["CKA-001"], ["CKA-001"])
            inst.record_compiled_instructions("Compiled pack body")
            inst.record_failure("Attempted call with api_key=sk-secretvalue123456789")
            r_path = ws / "receipt.json"
            rec = inst.finalize(r_path)
            self.assertIsNone(rec.provider_reported_usage)
            self.assertNotIn("sk-secretvalue123456789", r_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
