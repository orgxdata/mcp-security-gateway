#!/usr/bin/env python3
"""
Targeted verification tests for Windows & POSIX Bounded Compute Worker (v0.2.3-patch5).

Preserves all 13 patch4 tests and adds 7 targeted tests for process-handle lifecycle,
job-wide descendant cleanup, per-invocation I/O write safeguard, temp-file reclamation,
and CKA/DKA compatibility under the 8 MiB write-transfer threshold.

Note: These tests provide targeted regression and controlled concurrency verification,
not comprehensive multi-tenant or production concurrency certification.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import inspect
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import ois_exec_core.security_broker as sb
from ois_exec_core.security_broker import (
    BrokerSecurityError,
    DEFAULT_MAX_IO_WRITE_BYTES,
    WIN32_ERROR_NOT_ENOUGH_QUOTA,
    WIN32_STATUS_QUOTA_EXCEEDED,
    WIN32_WATCHDOG_CPU_EXIT_CODE,
    WIN32_WATCHDOG_IO_EXIT_CODE,
    _evaluate_windows_watchdog_poll,
    _release_windows_process_handles,
    _run_bounded_python_code,
    _run_windows_job_bounded_worker,
    run_bounded_compute_worker,
)

SPIN_LOOP = "x = 0\nwhile True:\n    x += 1"


class TestBoundedComputeWorkerHardening(unittest.TestCase):
    def test_01_normal_worker_execution(self) -> None:
        t0 = time.monotonic()
        res = run_bounded_compute_worker([10, 20, 30], cpu_seconds=2, wall_timeout=3)
        elapsed = time.monotonic() - t0
        self.assertEqual(res["count"], 3)
        self.assertEqual(res["sum"], 60)
        self.assertLess(elapsed, 2.5, f"Normal compute took too long: {elapsed:.2f}s")
        acct = res["accounting"]
        self.assertEqual(acct["termination_reason"], "completed")
        self.assertFalse(acct["timed_out"])
        self.assertEqual(acct["exit_code"], 0)
        self.assertEqual(acct["active_processes"], 0)
        self.assertTrue(acct["root_exited"])
        self.assertTrue(acct["job_cleanup_verified"])
        self.assertIsNone(acct["cleanup_failure"])
        self.assertEqual(acct["max_io_write_bytes"], DEFAULT_MAX_IO_WRITE_BYTES)
        self.assertGreater(acct["actual_output_bytes"], 0)
        self.assertEqual(acct["io_write_overshoot_bytes"], 0)
        self.assertTrue(acct["execution_id"])
        if sys.platform == "win32":
            self.assertEqual(res["resource_enforcement"], "windows_job_object_cpu_mem_and_timeout")
            self.assertEqual(acct["watchdog_mode"], "single_loop_inline")
            self.assertTrue(acct["queried"])
        else:
            self.assertEqual(res["resource_enforcement"], "posix_rlimit_cpu_and_timeout")

    def test_02_cpu_quota_termination(self) -> None:
        acct: dict = {}
        rc, _, _, mode = _run_bounded_python_code(
            SPIN_LOOP,
            cpu_seconds=1,
            wall_timeout=10,
            accounting_out=acct,
        )
        self.assertNotEqual(rc, 0, f"CPU spin loop unexpectedly exited 0 under {mode}")
        self.assertFalse(acct["timed_out"], f"Hit wall timeout instead of CPU enforcement: {acct}")
        self.assertIn(
            acct["termination_reason"],
            ("watchdog_cpu_termination", "native_quota_termination"),
            f"Unexpected termination_reason: {acct}",
        )
        self.assertEqual(acct["active_processes"], 0)
        self.assertTrue(acct["job_cleanup_verified"])
        if sys.platform == "win32":
            self.assertTrue(acct["queried"])
            self.assertIn(
                rc,
                (WIN32_WATCHDOG_CPU_EXIT_CODE, WIN32_STATUS_QUOTA_EXCEEDED, WIN32_ERROR_NOT_ENOUGH_QUOTA),
                f"Unexpected Windows CPU termination rc={rc}: {acct}",
            )

    def test_03_cpu_budget_adherence_upper_bound(self) -> None:
        acct: dict = {}
        rc, _, _, _ = _run_bounded_python_code(
            SPIN_LOOP,
            cpu_seconds=1,
            wall_timeout=10,
            accounting_out=acct,
        )
        self.assertNotEqual(rc, 0)
        self.assertIn(acct["termination_reason"], ("watchdog_cpu_termination", "native_quota_termination"))
        self.assertIsNotNone(acct["user_time_s"], f"Missing user_time_s telemetry: {acct}")
        self.assertGreaterEqual(acct["user_time_s"], 0.9, f"Terminated prematurely before 1s budget: {acct}")
        self.assertLessEqual(
            acct["user_time_s"],
            2.0,
            f"User-mode CPU overshoot exceeded 2.0s upper bound on 1s limit: {acct}",
        )
        self.assertLess(
            acct["wall_elapsed_s"],
            4.0,
            f"Wall elapsed time exceeded 4.0s upper bound on 1s CPU limit: {acct}",
        )

    def test_04_repeated_cpu_enforcement(self) -> None:
        exec_ids: set[str] = set()
        for idx in range(5):
            acct: dict = {}
            rc, _, _, _ = _run_bounded_python_code(
                SPIN_LOOP,
                cpu_seconds=1,
                wall_timeout=10,
                accounting_out=acct,
            )
            self.assertNotEqual(rc, 0, f"Run {idx + 1} unexpectedly exited 0: {acct}")
            self.assertIn(
                acct["termination_reason"],
                ("watchdog_cpu_termination", "native_quota_termination"),
                f"Run {idx + 1} did not terminate via CPU enforcement: {acct}",
            )
            self.assertLessEqual(acct["user_time_s"], 2.0, f"Run {idx + 1} overshot CPU bound: {acct}")
            self.assertEqual(acct["active_processes"], 0)
            exec_ids.add(acct["execution_id"])
        self.assertEqual(len(exec_ids), 5)

    def test_05_wall_timeout_enforcement(self) -> None:
        acct: dict = {}
        t0 = time.monotonic()
        with self.assertRaises(BrokerSecurityError) as ctx:
            _run_bounded_python_code(
                "import time; time.sleep(10)",
                cpu_seconds=2,
                wall_timeout=1,
                accounting_out=acct,
            )
        elapsed = time.monotonic() - t0
        self.assertIn("WORKER_WALL_TIMEOUT_EXCEEDED", str(ctx.exception))
        self.assertEqual(acct["termination_reason"], "wall_timeout_termination")
        self.assertTrue(acct["timed_out"])
        self.assertEqual(acct["active_processes"], 0)
        self.assertTrue(acct["job_cleanup_verified"])
        self.assertEqual(getattr(ctx.exception, "accounting", None), acct)
        self.assertLess(elapsed, 2.8, f"Timeout cleanup hung ({elapsed:.2f}s)")

    def test_06_memory_limit_enforcement(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Win32 Job Object memory limit test runs on Windows host.")
        acct: dict = {}
        rc, _, _, mode = _run_bounded_python_code(
            "a = bytearray(200 * 1024 * 1024); print(len(a))",
            cpu_seconds=2,
            memory_mb=64,
            wall_timeout=3,
            accounting_out=acct,
        )
        self.assertNotEqual(rc, 0, f"Memory limit did not stop 200 MiB allocation under {mode}")
        self.assertEqual(acct["active_processes"], 0)
        self.assertTrue(acct["job_cleanup_verified"])

    def test_07_watchdog_and_lifecycle_cleanup(self) -> None:
        self.assertFalse(hasattr(sb, "_LAST_WINDOWS_JOB_ACCOUNTING"))
        self.assertFalse(hasattr(sb, "_get_last_windows_job_accounting"))
        src = inspect.getsource(_run_windows_job_bounded_worker)
        self.assertIn("PROCESS_SUSPEND_RESUME = 0x0800", src)
        self.assertIn("kernel32.OpenProcess.restype = wintypes.HANDLE", src)
        self.assertIn("kernel32.CreateJobObjectW.restype = wintypes.HANDLE", src)
        self.assertIn("kernel32.QueryInformationJobObject.restype = wintypes.BOOL", src)
        self.assertIn("kernel32.WaitForSingleObject.restype = wintypes.DWORD", src)
        self.assertIn("ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]", src)
        self.assertIn("JobObjectBasicAndIoAccountingInformation = 8", src)
        self.assertIn("JobObjectBasicProcessIdList = 3", src)
        self.assertIn("WINDOWS_RESUME_PROCESS_FAILED", src)
        self.assertIn("WINDOWS_JOB_ACCOUNTING_FAILED", src)
        self.assertIn("single_loop_inline", src)
        self.assertIn("kernel32.TerminateJobObject", src)

    def test_08_accounting_failure_fails_closed(self) -> None:
        self.assertEqual(
            _evaluate_windows_watchdog_poll(
                queried=False,
                user_time_ticks=0,
                cpu_limit_ticks=10_000_000,
                wall_elapsed_s=0.2,
                wall_timeout_s=5.0,
            ),
            "accounting_failure",
        )
        self.assertEqual(
            _evaluate_windows_watchdog_poll(
                queried=True,
                user_time_ticks=10_000_000,
                cpu_limit_ticks=10_000_000,
                wall_elapsed_s=1.1,
                wall_timeout_s=5.0,
            ),
            "watchdog_cpu",
        )
        self.assertEqual(
            _evaluate_windows_watchdog_poll(
                queried=True,
                user_time_ticks=2_000_000,
                cpu_limit_ticks=10_000_000,
                wall_elapsed_s=0.4,
                wall_timeout_s=5.0,
                io_write_bytes=9 * 1024 * 1024,
                max_io_write_bytes=8 * 1024 * 1024,
            ),
            "watchdog_io_write",
        )
        self.assertEqual(
            _evaluate_windows_watchdog_poll(
                queried=True,
                user_time_ticks=2_000_000,
                cpu_limit_ticks=10_000_000,
                wall_elapsed_s=5.0,
                wall_timeout_s=5.0,
            ),
            "wall_timeout",
        )
        self.assertEqual(
            _evaluate_windows_watchdog_poll(
                queried=True,
                user_time_ticks=2_000_000,
                cpu_limit_ticks=10_000_000,
                wall_elapsed_s=0.3,
                wall_timeout_s=5.0,
                io_write_bytes=1024,
                max_io_write_bytes=8 * 1024 * 1024,
            ),
            "continue",
        )

        if sys.platform == "win32":
            acct: dict = {}
            with self.assertRaises(BrokerSecurityError) as ctx:
                _run_bounded_python_code(
                    "import time; time.sleep(5)",
                    cpu_seconds=2,
                    wall_timeout=5,
                    accounting_out=acct,
                    _accounting_query_override=lambda _job: (False, None),
                )
            self.assertIn("WINDOWS_JOB_ACCOUNTING_FAILED", str(ctx.exception))
            self.assertEqual(acct["termination_reason"], "accounting_query_failure")
            self.assertFalse(acct["queried"])
            self.assertEqual(getattr(ctx.exception, "accounting", None), acct)

    def test_09_concurrent_independent_workers(self) -> None:
        inputs = [[1, 2, 3], [10, 20, 30], [100, 200, 300], [7, 8, 9, 10]]
        expected = [6, 60, 600, 34]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda nums: run_bounded_compute_worker(nums, cpu_seconds=2, wall_timeout=4), inputs))
        self.assertEqual([r["sum"] for r in results], expected)
        exec_ids = {r["accounting"]["execution_id"] for r in results}
        self.assertEqual(len(exec_ids), 4)
        for r in results:
            self.assertEqual(r["accounting"]["termination_reason"], "completed")
            self.assertEqual(r["accounting"]["active_processes"], 0)
            self.assertTrue(r["accounting"]["job_cleanup_verified"])

    def test_10_concurrent_workers_different_cpu_limits(self) -> None:
        def _run_spin(limit_s: int) -> tuple[int, dict]:
            acct: dict = {}
            rc, _, _, _ = _run_bounded_python_code(
                SPIN_LOOP,
                cpu_seconds=limit_s,
                wall_timeout=10,
                accounting_out=acct,
            )
            return rc, acct

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_short = pool.submit(_run_spin, 1)
            f_long = pool.submit(_run_spin, 3)
            rc_short, acct_short = f_short.result()
            rc_long, acct_long = f_long.result()

        self.assertNotEqual(rc_short, 0)
        self.assertNotEqual(rc_long, 0)
        self.assertEqual(acct_short["cpu_limit_s"], 1)
        self.assertEqual(acct_long["cpu_limit_s"], 3)
        self.assertNotEqual(acct_short["execution_id"], acct_long["execution_id"])
        self.assertLess(acct_short["user_time_s"], acct_long["user_time_s"])
        self.assertLessEqual(acct_short["user_time_s"], 2.0)
        self.assertLessEqual(acct_long["user_time_s"], 4.2)

    def test_11_concurrent_successful_and_terminated_workers_isolation(self) -> None:
        def _runaway() -> tuple[int, dict]:
            acct: dict = {}
            rc, _, _, _ = _run_bounded_python_code(
                SPIN_LOOP,
                cpu_seconds=1,
                wall_timeout=10,
                accounting_out=acct,
            )
            return rc, acct

        def _healthy(nums: list[int], delay_s: float) -> tuple[int, str, dict]:
            acct: dict = {}
            code = (
                "import json, sys, time; "
                f"time.sleep({delay_s}); "
                "nums = json.loads(sys.argv[1]); "
                "print(json.dumps({'sum': sum(nums)}))"
            )
            rc, out, _, _ = _run_bounded_python_code(
                code,
                arg_json=str(nums),
                cpu_seconds=2,
                wall_timeout=5,
                accounting_out=acct,
            )
            return rc, out.strip(), acct

        with ThreadPoolExecutor(max_workers=4) as pool:
            f_bad = pool.submit(_runaway)
            f_ok1 = pool.submit(_healthy, [10, 20, 30], 0.3)
            f_ok2 = pool.submit(_healthy, [100, 200, 300], 0.6)
            f_ok3 = pool.submit(_healthy, [7, 8, 9], 0.9)

            rc_bad, acct_bad = f_bad.result()
            res_ok = [f_ok1.result(), f_ok2.result(), f_ok3.result()]

        self.assertNotEqual(rc_bad, 0)
        self.assertIn(acct_bad["termination_reason"], ("watchdog_cpu_termination", "native_quota_termination"))
        self.assertEqual(acct_bad["active_processes"], 0)

        for expected_sum, (rc_ok, out_ok, acct_ok) in zip((60, 600, 24), res_ok):
            self.assertEqual(rc_ok, 0, f"Healthy worker corrupted/terminated: {acct_ok}")
            self.assertIn(f'"sum": {expected_sum}', out_ok)
            self.assertEqual(acct_ok["termination_reason"], "completed")
            self.assertEqual(acct_ok["active_processes"], 0)
            self.assertTrue(acct_ok["job_cleanup_verified"])

    def test_12_correct_attribution_of_accounting_telemetry(self) -> None:
        def _run_case(tag: str) -> dict:
            acct: dict = {}
            if tag == "ok":
                _run_bounded_python_code("print('ok')", cpu_seconds=2, wall_timeout=4, accounting_out=acct)
            elif tag == "timeout":
                try:
                    _run_bounded_python_code("import time; time.sleep(5)", cpu_seconds=2, wall_timeout=1, accounting_out=acct)
                except BrokerSecurityError:
                    pass
            elif tag == "cpu":
                _run_bounded_python_code(SPIN_LOOP, cpu_seconds=1, wall_timeout=10, accounting_out=acct)
            return acct

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_ok = pool.submit(_run_case, "ok")
            f_to = pool.submit(_run_case, "timeout")
            f_cpu = pool.submit(_run_case, "cpu")
            a_ok, a_to, a_cpu = f_ok.result(), f_to.result(), f_cpu.result()

        self.assertEqual(a_ok["termination_reason"], "completed")
        self.assertEqual(a_to["termination_reason"], "wall_timeout_termination")
        self.assertIn(a_cpu["termination_reason"], ("watchdog_cpu_termination", "native_quota_termination"))
        self.assertEqual(len({a_ok["execution_id"], a_to["execution_id"], a_cpu["execution_id"]}), 3)

    def test_13_no_remaining_worker_processes_or_watchdog_threads(self) -> None:
        threads_before = {t.ident for t in threading.enumerate()}
        acct_ok: dict = {}
        acct_cpu: dict = {}
        _run_bounded_python_code("print(1)", cpu_seconds=2, wall_timeout=3, accounting_out=acct_ok)
        _run_bounded_python_code(SPIN_LOOP, cpu_seconds=1, wall_timeout=10, accounting_out=acct_cpu)
        threads_after = {t.ident for t in threading.enumerate()}

        self.assertEqual(threads_after - threads_before, set(), "Unexpected lingering threads after worker runs")
        self.assertEqual(acct_ok["active_processes"], 0)
        self.assertEqual(acct_cpu["active_processes"], 0)

    def test_14_root_exit_with_surviving_descendant_cleaned_up(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Win32 Job Object surviving-descendant cleanup test runs on Windows host.")
        # Worker spawns a sleeping child process and exits immediately with rc=0
        code = (
            "import subprocess, sys; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); "
            "print('root_done')"
        )
        acct: dict = {}
        rc, out, _, _ = _run_bounded_python_code(
            code,
            cpu_seconds=2,
            wall_timeout=5,
            accounting_out=acct,
        )
        self.assertEqual(rc, 0)
        self.assertIn("root_done", out)
        self.assertEqual(acct["termination_reason"], "completed")
        self.assertTrue(acct["root_exited"])
        self.assertTrue(acct["unexpected_descendants_detected"], f"Expected surviving descendant detection: {acct}")
        self.assertGreaterEqual(acct["unexpected_descendants_count"], 1)
        self.assertEqual(acct["active_processes"], 0)
        self.assertEqual(acct["remaining_job_pids"], 0)
        self.assertTrue(acct["job_cleanup_verified"])

    def test_15_process_handle_lifecycle_safety(self) -> None:
        # Verify _release_windows_process_handles is idempotent and never closes active proc._handle
        class _FakeHandle:
            def __init__(self) -> None:
                self.closed = False
                self.close_calls = 0

            def Close(self) -> None:
                if not self.closed:
                    self.closed = True
                    self.close_calls += 1

        class _FakeProc:
            def __init__(self, rc: int | None) -> None:
                self.returncode = rc
                self._handle = _FakeHandle()

        closed_h: list[int] = []
        # 1. Running process (returncode=None): must NOT close proc._handle
        p_running = _FakeProc(rc=None)
        _release_windows_process_handles(p_running, 1234, closed_h.append)
        self.assertEqual(closed_h, [1234])
        self.assertFalse(p_running._handle.closed)

        # 2. Exited process (returncode=0): closes proc._handle exactly once even if called twice
        p_done = _FakeProc(rc=0)
        _release_windows_process_handles(p_done, 5678, closed_h.append)
        _release_windows_process_handles(p_done, None, closed_h.append)
        self.assertEqual(closed_h, [1234, 5678])
        self.assertTrue(p_done._handle.closed)
        self.assertEqual(p_done._handle.close_calls, 1)

    def test_16_excessive_output_io_threshold_termination(self) -> None:
        # Controlled worker writes 64 KiB chunks with short pauses under a 512 KiB I/O write threshold
        code = (
            "import sys, time\n"
            "chunk = 'A' * 65536\n"
            "for _ in range(60):\n"
            "    sys.stdout.write(chunk)\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(0.02)\n"
        )
        acct: dict = {}
        threshold = 512 * 1024
        rc, _, _, _ = _run_bounded_python_code(
            code,
            cpu_seconds=5,
            wall_timeout=10,
            max_io_write_bytes=threshold,
            accounting_out=acct,
        )
        self.assertEqual(rc, WIN32_WATCHDOG_IO_EXIT_CODE)
        self.assertIn(acct["termination_reason"], ("watchdog_io_write_termination", "io_write_limit_exceeded"))
        self.assertEqual(acct["max_io_write_bytes"], threshold)
        self.assertGreater(acct["io_write_bytes"], threshold)
        self.assertGreater(acct["io_write_overshoot_bytes"], 0)
        self.assertGreater(acct["actual_output_bytes"], 0)
        self.assertLessEqual(acct["captured_output_bytes"], sb.WORKER_MAX_CAPTURE_BYTES)
        self.assertEqual(acct["active_processes"], 0)
        self.assertTrue(acct["job_cleanup_verified"])

    def test_17_rapid_output_normal_exit_detected(self) -> None:
        # Fast worker writes 256 KiB in one burst and exits 0 immediately under a 64 KiB cap;
        # post-completion I/O verification MUST catch it even if it exits between polls.
        code = "import sys; sys.stdout.write('B' * 262144); sys.stdout.flush()"
        acct: dict = {}
        threshold = 64 * 1024
        rc, _, _, _ = _run_bounded_python_code(
            code,
            cpu_seconds=3,
            wall_timeout=5,
            max_io_write_bytes=threshold,
            accounting_out=acct,
        )
        self.assertEqual(rc, WIN32_WATCHDOG_IO_EXIT_CODE)
        self.assertIn(acct["termination_reason"], ("io_write_limit_exceeded", "watchdog_io_write_termination"))
        self.assertGreater(acct["io_write_bytes"], threshold)
        self.assertGreater(acct["io_write_overshoot_bytes"], 0)
        self.assertEqual(acct["active_processes"], 0)
        self.assertTrue(acct["job_cleanup_verified"])

    def test_18_concurrent_workers_independent_io_budgets_and_isolation(self) -> None:
        def _burst(size_bytes: int, limit_bytes: int) -> tuple[int, dict]:
            acct: dict = {}
            code = f"import sys; sys.stdout.write('C' * {size_bytes}); sys.stdout.flush()"
            rc, _, _, _ = _run_bounded_python_code(
                code,
                cpu_seconds=3,
                wall_timeout=5,
                max_io_write_bytes=limit_bytes,
                accounting_out=acct,
            )
            return rc, acct

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_over = pool.submit(_burst, 200_000, 64 * 1024)
            f_ok1 = pool.submit(_burst, 128_000, DEFAULT_MAX_IO_WRITE_BYTES)
            f_ok2 = pool.submit(_burst, 16_000, DEFAULT_MAX_IO_WRITE_BYTES)
            rc_over, a_over = f_over.result()
            rc_ok1, a_ok1 = f_ok1.result()
            rc_ok2, a_ok2 = f_ok2.result()

        self.assertEqual(rc_over, WIN32_WATCHDOG_IO_EXIT_CODE)
        self.assertIn(a_over["termination_reason"], ("io_write_limit_exceeded", "watchdog_io_write_termination"))
        self.assertEqual(a_over["max_io_write_bytes"], 64 * 1024)

        for rc_ok, a_ok in ((rc_ok1, a_ok1), (rc_ok2, a_ok2)):
            self.assertEqual(rc_ok, 0, f"Healthy concurrent worker affected by I/O termination: {a_ok}")
            self.assertEqual(a_ok["termination_reason"], "completed")
            self.assertEqual(a_ok["max_io_write_bytes"], DEFAULT_MAX_IO_WRITE_BYTES)
            self.assertEqual(a_ok["io_write_overshoot_bytes"], 0)
            self.assertEqual(a_ok["active_processes"], 0)

    def test_19_temporary_file_reclamation(self) -> None:
        # Confirm delete-on-close TemporaryFile handles leave zero files behind after normal & terminated runs
        old_tempdir = tempfile.tempdir
        with tempfile.TemporaryDirectory() as isolated_tmp:
            tempfile.tempdir = isolated_tmp
            try:
                run_bounded_compute_worker([1, 2, 3, 4], cpu_seconds=2, wall_timeout=3)
                acct: dict = {}
                _run_bounded_python_code(
                    "import sys; sys.stdout.write('D' * 131072); sys.stdout.flush()",
                    cpu_seconds=2,
                    wall_timeout=3,
                    max_io_write_bytes=32 * 1024,
                    accounting_out=acct,
                )
            finally:
                tempfile.tempdir = old_tempdir
            leftover = list(Path(isolated_tmp).iterdir())
            self.assertEqual(leftover, [], f"Temporary files were not reclaimed: {leftover}")

    def test_20_cka_and_dka_compatibility_under_8mib_io_cap(self) -> None:
        # Verify legitimate CKA/DKA federation load + bounded compute works cleanly under default 8 MiB I/O cap
        from ois_exec_core.adapters import build_federated_cka_dka_registry

        cka_mods = REPO_ROOT / "bundled_modules" / "demo_cka" / "modules"
        dka_mods = REPO_ROOT / "bundled_modules" / "demo_dka" / "modules"
        dka_schema = REPO_ROOT / "bundled_modules" / "demo_dka" / "schemas" / "dka_module.schema.json"
        fed, errs = build_federated_cka_dka_registry(cka_mods, dka_mods, dka_schema)
        self.assertEqual(errs, [])
        self.assertEqual(len(fed.modules), 8)

        res = run_bounded_compute_worker(list(range(1, 101)), cpu_seconds=2, wall_timeout=3)
        self.assertEqual(res["count"], 100)
        self.assertEqual(res["sum"], 5050)
        acct = res["accounting"]
        self.assertEqual(acct["termination_reason"], "completed")
        self.assertEqual(acct["max_io_write_bytes"], DEFAULT_MAX_IO_WRITE_BYTES)
        self.assertEqual(acct["io_write_overshoot_bytes"], 0)
        self.assertEqual(acct["active_processes"], 0)
        self.assertTrue(acct["job_cleanup_verified"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
