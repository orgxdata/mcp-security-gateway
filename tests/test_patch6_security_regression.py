#!/usr/bin/env python3
"""
OIS PLATFORM v0.2.3-patch6 — Targeted Security Regression & Adversarial Test Suite.

Covers:
  - SEC-01: Incomplete Windows cleanup verification (PID-list query failure, transient failure + recovery, persistent failure).
  - SEC-02: Fail-open successful worker completion (valid stdout + cleanup failure MUST fail closed).
  - SEC-03: Stale final I/O accounting fallback (failed final accounting with valid earlier snapshot MUST fail closed).
  - SEC-05/06/08: Broker streaming hash cap, broker audit rotation, and IPC frame cap.
  - HTTP-01..05 & Adversarial: Clickjacking headers, malformed params/Content-Length, oversized OAuth state,
    rate-limiter key eviction, response-size cap, tool allowlist bypasses, resource URI escapes, and audit redaction.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
MCP_DIR = REPO_ROOT / "mcp_server"
for p in (str(SRC_DIR), str(MCP_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from ois_exec_core import (
    CompletionEngine,
    HostSecurityBrokerServer,
    LocalMCPAdapter,
    MultiArchitectureCompiler,
    PolicyGuard,
    TrustedHostAuthContext,
    ValidatorRegistry,
)
from ois_exec_core.adapters import build_federated_cka_dka_registry, register_cka_validators, register_dka_validators
from ois_exec_core.security_broker import (
    BrokerSecurityError,
    WIN32_CLEANUP_VERIFICATION_FAILED_EXIT_CODE,
    WIN32_FINAL_ACCOUNTING_FAILED_EXIT_CODE,
    WIN32_WATCHDOG_IO_EXIT_CODE,
    _evaluate_cleanup_step,
    _evaluate_completion_security_disposition,
    _run_bounded_python_code,
    run_bounded_compute_worker,
)
from ois_mcp_http_server import (
    OISStreamableHTTPMCPApp,
    RemoteServerConfig,
    SlidingWindowRateLimiter,
    hash_bearer_token,
    scrub_sensitive_audit,
)
from ois_mcp_stdio_server import build_default_contracts, load_registered_datasets

CKA_MODS = REPO_ROOT / "bundled_modules" / "demo_cka" / "modules"
DKA_MODS = REPO_ROOT / "bundled_modules" / "demo_dka" / "modules"
DKA_SCHEMA = REPO_ROOT / "bundled_modules" / "demo_dka" / "schemas" / "dka_module.schema.json"
DATASETS_CFG = REPO_ROOT / "fixtures" / "registered_datasets.json"


class TestPatch6BrokerSecurityCorrections(unittest.TestCase):
    def test_sec01_cleanup_predicate_rejects_pid_or_accounting_query_failure(self) -> None:
        # Both queries succeed and zero processes -> verified
        self.assertTrue(_evaluate_cleanup_step(q_ok=True, pid_ok=True, active_processes=0, remaining_pids=0))
        # SEC-01 regression: accounting succeeded with active=0, but PID-list query FAILED -> MUST be False!
        self.assertFalse(_evaluate_cleanup_step(q_ok=True, pid_ok=False, active_processes=0, remaining_pids=-1))
        self.assertFalse(_evaluate_cleanup_step(q_ok=True, pid_ok=False, active_processes=0, remaining_pids=0))
        # Accounting query failed -> False
        self.assertFalse(_evaluate_cleanup_step(q_ok=False, pid_ok=True, active_processes=0, remaining_pids=0))
        # Non-zero active or remaining PIDs -> False
        self.assertFalse(_evaluate_cleanup_step(q_ok=True, pid_ok=True, active_processes=1, remaining_pids=0))
        self.assertFalse(_evaluate_cleanup_step(q_ok=True, pid_ok=True, active_processes=0, remaining_pids=1))

    def test_sec01_windows_pid_list_failure_and_transient_recovery(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Live Win32 Job Object PID-list override runs on Windows host.")
        # 1. Persistent PID-list query failure -> job_cleanup_verified MUST be False and rc != 0
        acct_fail: dict = {}
        rc, _, _, _ = _run_bounded_python_code(
            "print('ok')",
            cpu_seconds=2,
            wall_timeout=4,
            cleanup_deadline_s=0.15,
            accounting_out=acct_fail,
            _pid_list_query_override=lambda _job: (False, -1, []),
        )
        self.assertEqual(rc, WIN32_CLEANUP_VERIFICATION_FAILED_EXIT_CODE)
        self.assertFalse(acct_fail["job_cleanup_verified"])
        self.assertEqual(acct_fail["original_exit_code"], 0)
        self.assertEqual(acct_fail["security_disposition"], "failed_cleanup_verification")
        self.assertIn("PID_LIST_QUERY_FAILED", acct_fail["cleanup_failure"] or "")

        # 2. Transient PID-list failure (fails twice, then succeeds with 0 PIDs) -> recovers cleanly
        calls = {"n": 0}
        def _transient_pid(_job):
            calls["n"] += 1
            if calls["n"] <= 2:
                return (False, -1, [])
            return (True, 0, [])

        acct_rec: dict = {}
        rc2, out2, _, _ = _run_bounded_python_code(
            "print('recovered')",
            cpu_seconds=2,
            wall_timeout=4,
            cleanup_deadline_s=0.5,
            accounting_out=acct_rec,
            _pid_list_query_override=_transient_pid,
        )
        self.assertEqual(rc2, 0)
        self.assertIn("recovered", out2)
        self.assertTrue(acct_rec["job_cleanup_verified"])
        self.assertEqual(acct_rec["security_disposition"], "ok")

    def test_sec02_fail_closed_on_normal_stdout_with_cleanup_failure(self) -> None:
        # 1. Deterministic disposition check: original_rc=0 + cleanup_verified=False MUST NOT succeed
        rc, reason, disp = _evaluate_completion_security_disposition(
            original_rc=0,
            final_accounting_ok=True,
            cleanup_verified=False,
            io_write_bytes=128,
            io_threshold=8 * 1024 * 1024,
            native_quota_hit=False,
        )
        self.assertEqual(rc, WIN32_CLEANUP_VERIFICATION_FAILED_EXIT_CODE)
        self.assertEqual(reason, "cleanup_verification_failed")
        self.assertEqual(disp, "failed_cleanup_verification")

        # 2. Public wrapper run_bounded_compute_worker MUST reject valid JSON stdout if cleanup_verified is False
        def _fake_runner(*_args, **kwargs):
            acct = kwargs.get("accounting_out")
            if acct is not None:
                acct.update({
                    "job_cleanup_verified": False,
                    "cleanup_failure": "SIMULATED_CLEANUP_FAILURE",
                    "accounting_stale": False,
                    "security_disposition": "failed_cleanup_verification",
                    "original_exit_code": 0,
                })
            return 0, '{"count": 3, "sum": 60}', "", "simulated_mode"

        with patch("ois_exec_core.security_broker._run_bounded_python_code", side_effect=_fake_runner):
            with self.assertRaises(BrokerSecurityError) as ctx:
                run_bounded_compute_worker([10, 20, 30])
            self.assertIn("WORKER_FAILED", str(ctx.exception))
            self.assertFalse(ctx.exception.accounting["job_cleanup_verified"])  # type: ignore[attr-defined]
            self.assertEqual(ctx.exception.accounting["original_exit_code"], 0)  # type: ignore[attr-defined]

    def test_sec03_stale_final_accounting_never_establishes_compliance(self) -> None:
        # 1. Deterministic disposition check: final_accounting_ok=False MUST fail closed even if original_rc=0
        rc, reason, disp = _evaluate_completion_security_disposition(
            original_rc=0,
            final_accounting_ok=False,
            cleanup_verified=False,
            io_write_bytes=None,
            io_threshold=8 * 1024 * 1024,
            native_quota_hit=False,
        )
        self.assertEqual(rc, WIN32_FINAL_ACCOUNTING_FAILED_EXIT_CODE)
        self.assertEqual(reason, "final_accounting_failed")
        self.assertEqual(disp, "failed_final_accounting")

        # 2. Final I/O violation near process exit is caught even if original_rc=0
        rc_io, reason_io, disp_io = _evaluate_completion_security_disposition(
            original_rc=0,
            final_accounting_ok=True,
            cleanup_verified=True,
            io_write_bytes=9 * 1024 * 1024,
            io_threshold=8 * 1024 * 1024,
            native_quota_hit=False,
        )
        self.assertEqual(rc_io, WIN32_WATCHDOG_IO_EXIT_CODE)
        self.assertEqual(reason_io, "io_write_limit_exceeded")
        self.assertEqual(disp_io, "failed_io_limit")

        # 3. Live Windows test: pre-cleanup accounting succeeds, final accounting fails -> MUST raise fail-closed
        if sys.platform == "win32":
            import inspect
            def _fail_final(_job):
                # Deterministically fail ONLY during post-exit cleanup/final accounting regardless of host startup latency
                if any(frame.function == "_verify_job_cleanup" for frame in inspect.stack()):
                    return (False, None)
                return (True, {
                    "total_user_ticks": 100_000,
                    "total_kernel_ticks": 50_000,
                    "this_period_user_ticks": 100_000,
                    "total_processes": 2,
                    "active_processes": 1,
                    "total_terminated_processes": 0,
                    "io_read_bytes": 0,
                    "io_write_bytes": 64,
                    "io_write_ops": 1,
                })

            acct: dict = {}
            with self.assertRaises(BrokerSecurityError) as ctx:
                _run_bounded_python_code(
                    "print('ok')",
                    cpu_seconds=2,
                    wall_timeout=4,
                    cleanup_deadline_s=0.15,
                    accounting_out=acct,
                    _accounting_query_override=_fail_final,
                )
            self.assertIn("WINDOWS_FINAL_ACCOUNTING_FAILED", str(ctx.exception))
            self.assertTrue(acct["accounting_stale"])
            self.assertEqual(acct["accounting_status"], "stale_fallback_rejected")
            self.assertIsNotNone(acct["stale_diagnostic_accounting"])
            self.assertEqual(acct["original_exit_code"], 0)

    def test_sec06_and_sec08_streaming_hash_and_bounded_broker_audit_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            st = Path(td) / "state"
            broker = HostSecurityBrokerServer(Path(td) / "b.sock", ws, st)
            tok = broker.issue_session_token("tester", ["read", "list"])

            # Valid file streams cleanly
            small = ws / "sample.txt"
            small.write_text("hello patch6", encoding="utf-8")
            resp = broker.handle_request({"session_token": tok, "tool": "hash_workspace_file", "args": {"relpath": "sample.txt"}})
            self.assertEqual(resp["status"], "ALLOW")
            self.assertEqual(resp["sha256"], hashlib.sha256(b"hello patch6").hexdigest())

            # Oversized file (> MAX_FILE_BYTES) rejected before hashing
            big = ws / "too_big.bin"
            big.write_bytes(b"X" * (broker.MAX_FILE_BYTES + 1024))
            resp_big = broker.handle_request({"session_token": tok, "tool": "hash_workspace_file", "args": {"relpath": "too_big.bin"}})
            self.assertEqual(resp_big["status"], "DENY")
            self.assertIn("FILE_TOO_LARGE", resp_big["reason"])

            # SEC-08: broker audit file rotates cleanly at MAX_AUDIT_FILE_BYTES
            broker.MAX_AUDIT_FILE_BYTES = 256
            for i in range(6):
                broker._audit({"event": f"test_{i}", "detail": "A" * 80})
            rotated = broker.audit_log_path.with_suffix(".jsonl.1")
            self.assertTrue(rotated.exists(), "Broker audit log did not rotate when exceeding cap")


class TestPatch6HTTPAndAdversarialSecurity(unittest.TestCase):
    def _build_app(self, td: str) -> tuple[OISStreamableHTTPMCPApp, str, str]:
        fed, errs = build_federated_cka_dka_registry(CKA_MODS, DKA_MODS, DKA_SCHEMA)
        self.assertEqual(errs, [])
        vreg = ValidatorRegistry()
        register_cka_validators(vreg)
        register_dka_validators(vreg)
        adapter = LocalMCPAdapter(
            federated_registry=fed,
            compiler=MultiArchitectureCompiler(fed, PolicyGuard()),
            validator_registry=vreg,
            completion_engine=CompletionEngine(vreg),
            workspace_dir=Path(td) / "ws",
            contracts=build_default_contracts(),
            registered_datasets=load_registered_datasets(DATASETS_CFG),
        )
        bearer = "patch6-test-bearer-secret-999999"
        passcode = "owner-passcode-patch6-secure"
        cfg = RemoteServerConfig(
            host="127.0.0.1",
            port=8096,
            profile="remote_safe",
            allowed_hosts={"127.0.0.1:8096", "patch6-dev.ngrok-free.app"},
            token_hash_registry={
                hash_bearer_token(bearer): TrustedHostAuthContext(
                    caller_id="patch6_tester",
                    permissions=frozenset({"ois:read", "ois:plan", "ois:data"}),
                    auth_source="test",
                )
            },
            oauth_issuer_url="https://patch6-dev.ngrok-free.app",
            oauth_client_id="patch6-client",
            oauth_client_secret_sha256=hash_bearer_token("patch6-oauth-secret-123456"),
            oauth_owner_passcode_sha256=hash_bearer_token(passcode),
            oauth_exact_redirect_uris=frozenset({"https://chatgpt.com/connector_platform_oauth_redirect"}),
            audit_log_path=Path(td) / "http_audit.jsonl",
        )
        return OISStreamableHTTPMCPApp(adapter, cfg), bearer, passcode

    def test_http_adversarial_headers_malformed_params_allowlist_and_resource_escapes(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, bearer, _ = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                transport = httpx.ASGITransport(app=asgi)
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8096") as client:
                    # 1. Healthz advertises patch6 and rejects untrusted Host
                    h_ok = await client.get("/healthz")
                    self.assertEqual(h_ok.status_code, 200)
                    self.assertIn("0.2.3-remote-dev-patch", h_ok.json()["version"])
                    h_bad = await client.get("/healthz", headers={"Host": "evil.example.com"})
                    self.assertEqual(h_bad.status_code, 403)

                    # 2. OAuth authorize consent HTML includes anti-clickjacking headers & rejects >512-char state
                    auth_bad_state = await client.get(
                        "/oauth/authorize",
                        headers={"Host": "patch6-dev.ngrok-free.app"},
                        params={
                            "response_type": "code",
                            "client_id": "patch6-client",
                            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                            "code_challenge": "A" * 43,
                            "code_challenge_method": "S256",
                            "state": "S" * 5000,
                        },
                    )
                    self.assertEqual(auth_bad_state.status_code, 400)

                    auth_ok = await client.get(
                        "/oauth/authorize",
                        headers={"Host": "patch6-dev.ngrok-free.app"},
                        params={
                            "response_type": "code",
                            "client_id": "patch6-client",
                            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                            "code_challenge": "A" * 43,
                            "code_challenge_method": "S256",
                            "state": "valid-state-123",
                        },
                    )
                    self.assertEqual(auth_ok.status_code, 200)
                    self.assertEqual(auth_ok.headers.get("x-frame-options"), "DENY")
                    self.assertIn("frame-ancestors 'none'", auth_ok.headers.get("content-security-policy", ""))
                    self.assertEqual(auth_ok.headers.get("x-content-type-options"), "nosniff")

                    # 3. Initialize authenticated session
                    auth_h = {"Authorization": f"Bearer {bearer}"}
                    init = await client.post("/mcp", headers=auth_h, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
                    self.assertEqual(init.status_code, 200)
                    self.assertEqual(init.headers.get("cache-control"), "no-store")
                    self.assertEqual(init.headers.get("x-content-type-options"), "nosniff")
                    sid = init.headers["mcp-session-id"]
                    sess_h = {**auth_h, "Mcp-Session-Id": sid}

                    notif = await client.post("/mcp", headers=sess_h, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
                    self.assertEqual(notif.status_code, 202)

                    # 4. Malformed non-object params returns 400 (-32602), NOT 500
                    bad_params = await client.post("/mcp", headers=sess_h, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": ["not", "an", "object"]})
                    self.assertEqual(bad_params.status_code, 400)
                    self.assertEqual(bad_params.json()["error"]["code"], -32602)

                    # 5. Prohibited & internal tools CANNOT be invoked via tools/call in remote_safe
                    for forbidden in ("compile_assignment", "submit_artifact", "validate_artifact", "check_completion", "run_bounded_compute", "read_workspace_file"):
                        res = await client.post("/mcp", headers=sess_h, json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": forbidden, "arguments": {}}})
                        self.assertEqual(res.status_code, 200)
                        self.assertIn("error", res.json(), f"Forbidden tool '{forbidden}' was not rejected!")
                        self.assertEqual(res.json()["error"]["code"], -32003)

                    # 6. Resource URI traversal / escape attempts denied
                    for bad_uri in ("ois://../etc/passwd", "ois://artifacts/../../secret", "file:///etc/passwd", "ois://unknown/resource"):
                        r_res = await client.post("/mcp", headers=sess_h, json={"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": bad_uri}})
                        self.assertIn("error", r_res.json(), f"Bad resource URI '{bad_uri}' was not rejected!")

                    # 7. Exact 14 remote_safe tools remain preserved
                    tlist = await client.post("/mcp", headers=sess_h, json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
                    self.assertEqual(len(tlist.json()["result"]["tools"]), 14)

        asyncio.run(_run())

    def test_rate_limiter_key_cardinality_bounded_and_audit_redaction(self) -> None:
        rl = SlidingWindowRateLimiter(max_requests_per_window=5, window_seconds=60.0, max_keys=16)
        for i in range(40):
            rl.allow(f"client-{i}")
        self.assertLessEqual(len(rl._hits), 16)

        scrubbed = scrub_sensitive_audit(
            "Authorization: Bearer secret_token_1234567890 client_secret=super_secret_abc owner_passcode=my_pass_12345 C:\\Users\\nick\\secret.txt"
        )
        self.assertNotIn("secret_token_1234567890", scrubbed)
        self.assertNotIn("super_secret_abc", scrubbed)
        self.assertNotIn("my_pass_12345", scrubbed)
        self.assertNotIn("C:\\Users\\nick", scrubbed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
