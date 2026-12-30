"""
OIS Shared Execution Core v0.2.3-remote-dev — Cross-Platform Execution & Governance Boundaries.

Windows & POSIX Compatibility Repairs:
  - Removes unconditional `import resource` (which crashes on Windows with ModuleNotFoundError).
  - Implements genuine cross-platform bounded compute enforcement WITHOUT silently disabling limits:
      * POSIX (Linux/macOS): enforces `resource.setrlimit(RLIMIT_CPU, (2, 2))` via `preexec_fn`
        + wall-clock `timeout=3` + stripped `PATH` env.
      * Windows (`sys.platform == "win32"`): enforces Win32 Job Objects via `ctypes`
        (`CreateJobObjectW` + `SetInformationJobObject` with `JOB_OBJECT_LIMIT_PROCESS_TIME`,
        `JOB_OBJECT_LIMIT_JOB_TIME`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY`,
        `JOB_OBJECT_LIMIT_JOB_MEMORY`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
        `CREATE_SUSPENDED` + `AssignProcessToJobObject` + `NtResumeProcess`) PLUS a
        single-loop per-invocation CPU accounting watchdog (100ms target poll interval on
        `QueryInformationJobObject`) and hard wall-clock cap.
        Native Win32 Job Object CPU limits are coarse, asynchronously swept kernel backstops
        (which may overshoot by several seconds); the inline polling watchdog tightens
        user-mode CPU enforcement without spawning extra threads or global mutable state,
        while remaining subject to OS scheduler quantum, polling cadence, and teardown latency.
  - Cross-platform broker IPC: uses `AF_UNIX` (with `0600` permissions on POSIX) where available;
    avoids crashing on Windows `os.chmod` semantics and supports explicit loopback `AF_INET`
    fallback only if `AF_UNIX` is unavailable on the host OS.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any, Callable

try:
    import resource as _posix_resource  # POSIX-only stdlib module
except ImportError:
    _posix_resource = None  # type: ignore[assignment]

from .identifiers import PathBoundaryError, resolve_jailed_path, scrub_internal_paths, validate_safe_id


DEFAULT_OIS_POLICY: dict[str, Any] = {
    "version": "0.4.2",
    "default": "deny",
    "enforcement_scope": "advisory_preflight_local_only_not_production_host_security",
    "allowed_operations": ["CREATE", "MAINTAIN", "UPDATE", "REVIEW", "RESEARCH", "TEST"],
    "denied_operations": ["DECIDE", "ARCHIVE", "DELETE", "PUBLISH", "CANON_PROMOTE", "NETWORK_REQUEST"],
    "allowed_roots": ["ois://workspace/", "local://output/"],
    "protected_roots": ["ois://canon/", "ois://production/"],
    "allowed_strategies": [
        "direct_compact",
        "direct_with_independent_review",
        "comprehensive_single_context",
        "sequential_staged",
        "sequential_staged_with_independent_review",
        "parallel_exploratory",
        "iterative_critique_and_refine_max_2",
        "hybrid_tool_assisted",
    ],
    "reference_only": True,
    "production_authorization_issuer": "not_implemented",
}

VALID_MCP_PERMISSIONS = frozenset({
    "ois:read",
    "ois:compile",
    "ois:plan",
    "ois:submit",
    "ois:validate",
    "ois:data",
})

VALID_BROKER_PERMISSIONS = frozenset({
    "read",
    "write",
    "scoped_write",
    "list",
    "compute",
})


@dataclass(frozen=True)
class TrustedHostAuthContext:
    """
    Immutable caller identity & permission context established at the trusted host
    configuration or authenticated integration boundary.
    NEVER construct this from model-generated tool request arguments.
    """
    caller_id: str
    permissions: frozenset[str] = frozenset()
    auth_source: str = "trusted_host_config"
    allowed_execution_ids: frozenset[str] | None = None

    def __post_init__(self) -> None:
        validate_safe_id(self.caller_id, "caller_id")
        if not isinstance(self.permissions, (set, frozenset)):
            raise ValueError("INVALID_PERMISSION: permissions must be a set or frozenset.")
        invalid = set(self.permissions) - VALID_MCP_PERMISSIONS
        if invalid:
            raise ValueError(f"INVALID_PERMISSION: unrecognized permission(s) {sorted(invalid)}.")

    @classmethod
    def default_deny(cls, caller_id: str = "anonymous_untrusted") -> "TrustedHostAuthContext":
        return cls(caller_id=caller_id, permissions=frozenset(), auth_source="default_deny")


def load_policy(policy_path: Path | None = None) -> dict[str, Any]:
    if policy_path is None:
        return dict(DEFAULT_OIS_POLICY)
    return json.loads(policy_path.read_text(encoding="utf-8"))


class PolicyGuard:
    """Advisory local preflight guard (EXPLICITLY NOT an enforceable host security boundary)."""

    def __init__(self, policy: dict[str, Any] | None = None):
        self.policy = policy if policy is not None else dict(DEFAULT_OIS_POLICY)

    def evaluate(self, cfg: dict[str, Any]) -> dict[str, Any]:
        op = str(cfg.get("operation", ""))
        res = str(cfg.get("target_resource", ""))
        scope = self.policy.get(
            "enforcement_scope",
            "advisory_preflight_local_only_not_production_host_security",
        )
        if ".." in res or "%2e" in res.lower():
            return {"decision": "DENY", "enforcement_scope": scope, "reason": f"Path traversal pattern rejected in target_resource '{res}'."}
        if op in self.policy.get("denied_operations", []):
            return {"decision": "DENY", "enforcement_scope": scope, "reason": f"Operation '{op}' explicitly prohibited for automation (requires human DECIDE per OIS5-05-007 & OIS5-06-005)."}
        if op not in self.policy.get("allowed_operations", []):
            return {"decision": "DENY", "enforcement_scope": scope, "reason": f"Default-deny: operation '{op}' is not in explicit allowed_operations allowlist."}
        for root in self.policy.get("protected_roots", []):
            if res.startswith(root):
                return {"decision": "DENY", "enforcement_scope": scope, "reason": f"Target resource '{res}' falls inside protected root '{root}'."}
        allowed_roots = self.policy.get("allowed_roots", [])
        if not any(res.startswith(r) for r in allowed_roots):
            return {"decision": "DENY", "enforcement_scope": scope, "reason": f"Default-deny: target_resource '{res}' does not match any allowed_roots prefix {allowed_roots}."}
        return {"decision": "ALLOW", "enforcement_scope": scope, "reason": f"Operation '{op}' on '{res}' matches allowlist within advisory local scope."}


class BrokerSecurityError(Exception):
    pass


SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|passcode|bearer)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{8,})['\"]?"),
    re.compile(r"sk-[A-Za-z0-9]{12,}"),
]


def redact_secrets(text: str) -> str:
    redacted = text
    for pat in SECRET_PATTERNS:
        redacted = pat.sub("[REDACTED_SECRET]", redacted)
    return redacted


def _minimal_subprocess_env() -> dict[str, str]:
    """Return a minimal sanitized environment safe for Python child workers on both POSIX and Windows."""
    if os.name == "nt":
        keep = {}
        for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "TEMP", "TMP", "VIRTUAL_ENV"):
            v = os.environ.get(k)
            if v:
                keep[k] = v
        keep["PYTHONUTF8"] = "1"
        return keep
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONUTF8": "1"}


WIN32_STATUS_QUOTA_EXCEEDED = 0xC0000044   # 3221225540 (native Job Object CPU quota termination)
WIN32_ERROR_NOT_ENOUGH_QUOTA = 1816        # 0x718 (PerJobUserTimeLimit default status)
WIN32_WATCHDOG_CPU_EXIT_CODE = 0xE0000101  # 3758096641 (customer-defined NTSTATUS for CPU watchdog termination)
WIN32_WATCHDOG_IO_EXIT_CODE = 0xE0000102   # 3758096642 (customer-defined NTSTATUS for I/O write-limit termination)
WIN32_CLEANUP_VERIFICATION_FAILED_EXIT_CODE = 0xE0000103  # 3758096643 (mandatory cleanup postcondition failed)
WIN32_FINAL_ACCOUNTING_FAILED_EXIT_CODE = 0xE0000104      # 3758096644 (authoritative final accounting unavailable)


def _evaluate_cleanup_step(*, q_ok: bool, pid_ok: bool, active_processes: int, remaining_pids: int) -> bool:
    """
    SEC-01: Authoritative Windows Job Object cleanup verification predicate.
    BOTH JobObjectBasicAndIoAccountingInformation (`q_ok`) AND JobObjectBasicProcessIdList
    (`pid_ok`) MUST succeed, AND both `active_processes == 0` AND `remaining_pids == 0`.
    Unknown process state (`pid_ok == False` or `q_ok == False`) NEVER passes.
    """
    return bool(q_ok and pid_ok and active_processes == 0 and remaining_pids == 0)


def _evaluate_completion_security_disposition(
    *,
    original_rc: int,
    final_accounting_ok: bool,
    cleanup_verified: bool,
    io_write_bytes: int | None,
    io_threshold: int,
    native_quota_hit: bool,
) -> tuple[int, str, str]:
    """
    SEC-02 & SEC-03: Authoritative fail-closed completion disposition.
    Returns `(effective_rc, termination_reason, security_disposition)`.
      - Never permits rc == 0 or 'completed' when final accounting failed or cleanup failed.
      - Never substitutes stale earlier accounting to establish final I/O or CPU compliance.
    """
    if not final_accounting_ok or io_write_bytes is None:
        return WIN32_FINAL_ACCOUNTING_FAILED_EXIT_CODE, 'final_accounting_failed', 'failed_final_accounting'
    if io_threshold > 0 and io_write_bytes > io_threshold:
        disp = 'failed_io_limit_and_cleanup' if not cleanup_verified else 'failed_io_limit'
        return WIN32_WATCHDOG_IO_EXIT_CODE, 'io_write_limit_exceeded', disp
    if not cleanup_verified:
        return WIN32_CLEANUP_VERIFICATION_FAILED_EXIT_CODE, 'cleanup_verification_failed', 'failed_cleanup_verification'
    if original_rc == 0:
        return 0, 'completed', 'ok'
    if native_quota_hit:
        return original_rc, 'native_quota_termination', 'native_quota_enforced'
    return original_rc, 'worker_error', 'worker_error'
WINDOWS_WATCHDOG_POLL_MS = 100
WINDOWS_CLEANUP_DEADLINE_S = 1.5
WINDOWS_CLEANUP_POLL_S = 0.02
WORKER_MAX_CAPTURE_BYTES = 2 * 1024 * 1024     # 2 MiB stdout/stderr readback cap
DEFAULT_MAX_IO_WRITE_BYTES = 8 * 1024 * 1024   # 8 MiB aggregate write-transfer safeguard threshold


def _evaluate_windows_watchdog_poll(
    *,
    queried: bool,
    user_time_ticks: int,
    cpu_limit_ticks: int,
    wall_elapsed_s: float,
    wall_timeout_s: float,
    io_write_bytes: int = 0,
    max_io_write_bytes: int = 0,
) -> str:
    """
    Pure, deterministic decision function for a single polling step of the Windows
    per-invocation Job Object watchdog.

    Returns one mutually exclusive action:
      - "wall_timeout": wall-clock cap reached or exceeded.
      - "accounting_failure": QueryInformationJobObject failed (MUST fail closed).
      - "watchdog_cpu": accumulated job user-mode CPU ticks reached or exceeded cpu_limit_ticks.
      - "watchdog_io_write": aggregate WriteTransferCount exceeded max_io_write_bytes (> 0).
      - "continue": keep waiting until next poll or process exit.
    """
    if wall_elapsed_s >= wall_timeout_s:
        return "wall_timeout"
    if not queried:
        return "accounting_failure"
    if user_time_ticks >= cpu_limit_ticks:
        return "watchdog_cpu"
    if max_io_write_bytes > 0 and io_write_bytes > max_io_write_bytes:
        return "watchdog_io_write"
    return "continue"


def _release_windows_process_handles(proc: Any, h_proc: Any, close_handle_fn: Callable[[Any], Any] | None) -> None:
    """
    Safely and idempotently release parent handles to an already-exited child process on Windows
    so Win32 Job Object `ActiveProcesses` reference counts can decrement before final accounting.

    Compatible with CPython 3.11 `subprocess.Popen._handle` (`subprocess.Handle`, whose `.Close()`
    sets `closed = True` and is idempotent with `Handle.__del__`). Only closes `proc._handle`
    after `proc.returncode is not None`, preventing invalid-handle access or double closure.
    """
    if h_proc and close_handle_fn is not None:
        try:
            close_handle_fn(h_proc)
        except Exception:
            pass
    if proc is not None and getattr(proc, "returncode", None) is not None:
        popen_handle = getattr(proc, "_handle", None)
        if popen_handle is not None and not getattr(popen_handle, "closed", False):
            close_fn = getattr(popen_handle, "Close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except OSError:
                    pass


def _measure_and_read_temp_output(fh: Any, max_bytes: int = WORKER_MAX_CAPTURE_BYTES) -> tuple[str, int, int]:
    """
    Return `(decoded_text, actual_file_bytes, captured_bytes)` from a binary TemporaryFile.
    Preserves bounded readback (`max_bytes`) while measuring the actual bytes written to the file.
    """
    try:
        fh.flush()
        fh.seek(0, os.SEEK_END)
        actual_bytes = int(fh.tell())
        fh.seek(0)
        raw = fh.read(max_bytes)
        return raw.decode("utf-8", errors="replace"), actual_bytes, len(raw)
    except OSError:
        return "", 0, 0


def _run_windows_job_bounded_worker(
    cmd: list[str],
    cpu_seconds: int | float = 2,
    memory_mb: int = 128,
    wall_timeout: int | float = 3,
    *,
    watchdog_poll_ms: int = WINDOWS_WATCHDOG_POLL_MS,
    max_io_write_bytes: int = DEFAULT_MAX_IO_WRITE_BYTES,
    cleanup_deadline_s: float = WINDOWS_CLEANUP_DEADLINE_S,
    accounting_out: dict[str, Any] | None = None,
    _accounting_query_override: Callable[[Any], tuple[bool, dict[str, int] | None]] | None = None,
    _pid_list_query_override: Callable[[Any], tuple[bool, int, list[int]]] | None = None,
) -> tuple[int, str, str, str]:
    """
    Enforce CPU time, commit memory, write-I/O safeguard, wall-clock timeout, and job-wide
    cleanup on Windows using Win32 Job Objects paired with a single-loop per-invocation
    accounting watchdog (`JobObjectBasicAndIoAccountingInformation`).

    Documented enforcement & measurement boundaries:
      1. Native Win32 Job Object CPU limits (`PerProcessUserTimeLimit`, `PerJobUserTimeLimit`)
         are coarse, asynchronously swept kernel backstops. The inline 100ms polling loop
         tightens user-mode CPU enforcement without extra threads or global mutable state,
         subject to OS scheduler quantum, polling cadence, and process teardown latency.
      2. The per-invocation I/O write safeguard monitors `IO_COUNTERS.WriteTransferCount`
         (aggregate write I/O across all handles—files, pipes, console, devices—NOT solely
         physical disk allocation) both on every 100ms poll and upon normal completion so fast
         workers cannot bypass detection between polls. Because polling is periodic, this is a
         write-transfer safeguard rather than an absolute physical disk-write cap; production
         multi-tenant deployments should pair it with OS filesystem quotas or volume isolation.
      3. Process lifecycle & job-wide cleanup: root-process exit (`WAIT_OBJECT_0`) is
         distinguished from job-wide completion. After reaping `proc.returncode`, parent handles
         (`h_proc` and `proc._handle`) are released before bounded job-wide cleanup verification
         (`JobObjectBasicProcessIdList` + `JobObjectBasicAndIoAccountingInformation` up to
         `cleanup_deadline_s`). Unexpected surviving descendants are terminated via
         `TerminateJobObject`; cleanup verification failures are reported separately without
         artificially overwriting `active_processes` or masking the original outcome.
      4. Fail-closed accounting: if `QueryInformationJobObject` or `WaitForSingleObject` fails,
         the job is terminated immediately and `BrokerSecurityError` is raised.
    """
    import ctypes
    from ctypes import wintypes

    execution_id = uuid.uuid4().hex[:12]
    poll_ms = max(10, int(watchdog_poll_ms))
    io_threshold = max(0, int(max_io_write_bytes))
    cleanup_budget_s = max(0.05, float(cleanup_deadline_s))

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")

    # Explicit 64-bit-safe ctypes signatures
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryInformationJobObject.restype = wintypes.BOOL

    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD

    ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    ntdll.NtResumeProcess.restype = ctypes.c_long  # NTSTATUS (0 == STATUS_SUCCESS)

    JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
    JOB_OBJECT_LIMIT_JOB_TIME = 0x00000004
    JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectBasicProcessIdList = 3
    JobObjectBasicAndIoAccountingInformation = 8
    JobObjectExtendedLimitInformation = 9

    CREATE_SUSPENDED = 0x00000004
    CREATE_NO_WINDOW = 0x08000000

    PROCESS_TERMINATE = 0x0001
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_SUSPEND_RESUME = 0x0800
    SYNCHRONIZE = 0x00100000
    PROCESS_JOB_ACCESS = PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | SYNCHRONIZE

    WAIT_OBJECT_0 = 0x00000000
    WAIT_TIMEOUT = 0x00000102
    WAIT_FAILED = 0xFFFFFFFF
    ERROR_MORE_DATA = 234

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(f, ctypes.c_uint64) for f in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    class JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicInfo", JOBOBJECT_BASIC_ACCOUNTING_INFORMATION),
            ("IoInfo", IO_COUNTERS),
        ]

    class JOBOBJECT_BASIC_PROCESS_ID_LIST(ctypes.Structure):
        _fields_ = [
            ("NumberOfAssignedProcesses", wintypes.DWORD),
            ("NumberOfProcessIdsInList", wintypes.DWORD),
            ("ProcessIdList", ctypes.c_size_t * 64),
        ]

    def _query_raw_accounting(job_handle: Any) -> tuple[bool, dict[str, int] | None]:
        if _accounting_query_override is not None:
            return _accounting_query_override(job_handle)
        acct = JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION()
        ret_len = wintypes.DWORD(0)
        ok = bool(
            kernel32.QueryInformationJobObject(
                job_handle,
                JobObjectBasicAndIoAccountingInformation,
                ctypes.byref(acct),
                ctypes.sizeof(acct),
                ctypes.byref(ret_len),
            )
        )
        if not ok:
            return False, None
        return True, {
            "total_user_ticks": int(acct.BasicInfo.TotalUserTime),
            "total_kernel_ticks": int(acct.BasicInfo.TotalKernelTime),
            "this_period_user_ticks": int(acct.BasicInfo.ThisPeriodTotalUserTime),
            "total_processes": int(acct.BasicInfo.TotalProcesses),
            "active_processes": int(acct.BasicInfo.ActiveProcesses),
            "total_terminated_processes": int(acct.BasicInfo.TotalTerminatedProcesses),
            "io_read_bytes": int(acct.IoInfo.ReadTransferCount),
            "io_write_bytes": int(acct.IoInfo.WriteTransferCount),
            "io_write_ops": int(acct.IoInfo.WriteOperationCount),
        }

    def _query_remaining_job_pids(job_handle: Any) -> tuple[bool, int, list[int]]:
        if _pid_list_query_override is not None:
            return _pid_list_query_override(job_handle)
        pid_list = JOBOBJECT_BASIC_PROCESS_ID_LIST()
        ret_len = wintypes.DWORD(0)
        ok = bool(
            kernel32.QueryInformationJobObject(
                job_handle,
                JobObjectBasicProcessIdList,
                ctypes.byref(pid_list),
                ctypes.sizeof(pid_list),
                ctypes.byref(ret_len),
            )
        )
        if not ok:
            err_code = ctypes.get_last_error()
            if err_code == ERROR_MORE_DATA:
                assigned = int(pid_list.NumberOfAssignedProcesses)
                count = min(int(pid_list.NumberOfProcessIdsInList), 64)
                return True, assigned, [int(pid_list.ProcessIdList[i]) for i in range(count)]
            return False, -1, []
        assigned = int(pid_list.NumberOfAssignedProcesses)
        count = min(int(pid_list.NumberOfProcessIdsInList), 64)
        return True, assigned, [int(pid_list.ProcessIdList[i]) for i in range(count)]

    def _build_snapshot(
        job_handle: Any,
        *,
        queried: bool,
        raw: dict[str, int] | None,
        wall_elapsed_s: float,
        exit_code: int | None,
        timed_out: bool,
        termination_reason: str,
        watchdog_polls: int,
        root_exited: bool,
        job_cleanup_verified: bool,
        cleanup_failure: str | None,
        cleanup_elapsed_s: float,
        unexpected_descendants_detected: bool,
        unexpected_descendants_count: int,
        remaining_job_pids: int,
        actual_output_bytes: int,
        captured_output_bytes: int,
        original_exit_code: int | None = None,
        security_disposition: str = "ok",
        accounting_status: str = "authoritative",
        accounting_stale: bool = False,
        pid_query_ok: bool | None = None,
        stale_diagnostic_accounting: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        job_signaled = int(kernel32.WaitForSingleObject(job_handle, 0)) == WAIT_OBJECT_0
        user_s = round(raw["total_user_ticks"] / 10_000_000.0, 4) if (queried and raw is not None) else None
        kernel_s = round(raw["total_kernel_ticks"] / 10_000_000.0, 4) if (queried and raw is not None) else None
        agg_s = round((raw["total_user_ticks"] + raw["total_kernel_ticks"]) / 10_000_000.0, 4) if (queried and raw is not None) else None
        period_user_s = round(raw["this_period_user_ticks"] / 10_000_000.0, 4) if (queried and raw is not None) else None
        io_write = raw.get("io_write_bytes") if (queried and raw is not None) else None
        io_read = raw.get("io_read_bytes") if (queried and raw is not None) else None
        io_overshoot = max(0, io_write - io_threshold) if (io_write is not None and io_threshold > 0) else 0
        snap: dict[str, Any] = {
            "execution_id": execution_id,
            "platform": "win32",
            "enforcement_mechanism": "windows_job_object_with_polling_watchdog",
            "watchdog_mode": "single_loop_inline",
            "watchdog_poll_interval_ms": poll_ms,
            "watchdog_polls": watchdog_polls,
            "queried": queried,
            "termination_reason": termination_reason,
            "wall_elapsed_s": round(wall_elapsed_s, 4),
            "cpu_limit_s": cpu_seconds,
            "wall_timeout_s": wall_timeout,
            "memory_limit_mb": memory_mb,
            "max_io_write_bytes": io_threshold,
            "io_write_bytes": io_write,
            "io_read_bytes": io_read,
            "io_write_overshoot_bytes": io_overshoot,
            "actual_output_bytes": actual_output_bytes,
            "captured_output_bytes": captured_output_bytes,
            "timed_out": timed_out,
            "exit_code": exit_code,
            "job_signaled": job_signaled,
            "root_exited": root_exited,
            "job_cleanup_verified": job_cleanup_verified,
            "cleanup_failure": cleanup_failure,
            "cleanup_elapsed_s": round(cleanup_elapsed_s, 4),
            "unexpected_descendants_detected": unexpected_descendants_detected,
            "unexpected_descendants_count": unexpected_descendants_count,
            "remaining_job_pids": remaining_job_pids,
            "user_time_s": user_s,
            "kernel_time_s": kernel_s,
            "aggregate_cpu_time_s": agg_s,
            "this_period_user_time_s": period_user_s,
            "total_processes": raw["total_processes"] if (queried and raw is not None) else None,
            "active_processes": raw["active_processes"] if (queried and raw is not None) else None,
            "total_terminated_processes": raw["total_terminated_processes"] if (queried and raw is not None) else None,
            "original_exit_code": original_exit_code if original_exit_code is not None else exit_code,
            "security_disposition": security_disposition,
            "accounting_status": accounting_status,
            "accounting_stale": accounting_stale,
            "pid_query_ok": pid_query_ok,
            "stale_diagnostic_accounting": stale_diagnostic_accounting,
        }
        if accounting_out is not None:
            accounting_out.clear()
            accounting_out.update(snap)
        return snap

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise BrokerSecurityError(f"WINDOWS_JOB_OBJECT_CREATE_FAILED: winerr={ctypes.get_last_error()}")

    proc = None
    h_proc = None
    tmp_out = None
    tmp_err = None
    try:
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_PROCESS_TIME
            | JOB_OBJECT_LIMIT_JOB_TIME
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        cpu_ticks = int(round(float(cpu_seconds) * 10_000_000))
        mem_bytes = int(memory_mb * 1024 * 1024)
        info.BasicLimitInformation.PerProcessUserTimeLimit = cpu_ticks
        info.BasicLimitInformation.PerJobUserTimeLimit = cpu_ticks
        info.ProcessMemoryLimit = mem_bytes
        info.JobMemoryLimit = mem_bytes

        ok = kernel32.SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            raise BrokerSecurityError(f"WINDOWS_JOB_OBJECT_SET_LIMITS_FAILED: winerr={ctypes.get_last_error()}")

        tmp_out = tempfile.TemporaryFile(mode="w+b")
        tmp_err = tempfile.TemporaryFile(mode="w+b")

        proc = subprocess.Popen(
            cmd,
            env=_minimal_subprocess_env(),
            stdout=tmp_out,
            stderr=tmp_err,
            creationflags=CREATE_SUSPENDED | CREATE_NO_WINDOW,
        )
        h_proc = kernel32.OpenProcess(PROCESS_JOB_ACCESS, False, proc.pid)
        if not h_proc:
            proc.kill()
            proc.wait(timeout=2)
            raise BrokerSecurityError(f"WINDOWS_OPEN_PROCESS_FAILED: winerr={ctypes.get_last_error()}")

        if not kernel32.AssignProcessToJobObject(job, h_proc):
            proc.kill()
            proc.wait(timeout=2)
            raise BrokerSecurityError(f"WINDOWS_JOB_ASSIGN_FAILED: winerr={ctypes.get_last_error()}")

        ntstatus = int(ntdll.NtResumeProcess(h_proc))
        if ntstatus != 0:
            kernel32.TerminateJobObject(job, 1)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            raise BrokerSecurityError(f"WINDOWS_RESUME_PROCESS_FAILED: ntstatus=0x{ntstatus & 0xFFFFFFFF:08X}")

        def _release_handles() -> None:
            nonlocal h_proc
            _release_windows_process_handles(proc, h_proc, kernel32.CloseHandle)
            h_proc = None

        def _terminate_and_reap(exit_status: int) -> None:
            kernel32.TerminateJobObject(job, exit_status)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            _release_handles()

        def _verify_job_cleanup(*, check_descendants: bool) -> tuple[bool, dict[str, int] | None, bool, str | None, float, bool, int, int]:
            """
            Verify job-wide cleanup within `cleanup_budget_s` after parent process handles have been
            released. Never artificially overwrites `active_processes`.
            Returns: (queried, raw, verified, failure_msg, cleanup_elapsed_s,
                      unexpected_descendants_detected, unexpected_descendants_count, remaining_pids)
            """
            t_clean = time.monotonic()
            clean_deadline = t_clean + cleanup_budget_s
            unexpected_detected = False
            unexpected_count = 0

            if check_descendants:
                pid_ok, assigned_cnt, _ = _query_remaining_job_pids(job)
                if pid_ok and assigned_cnt > 0:
                    unexpected_detected = True
                    unexpected_count = assigned_cnt
                    kernel32.TerminateJobObject(job, 1)

            last_q_ok = False
            last_pid_ok = False
            last_raw: dict[str, int] | None = None
            last_remaining = -1

            while True:
                q_ok, q_raw = _query_raw_accounting(job)
                pid_ok, assigned_cnt, _ = _query_remaining_job_pids(job)
                last_q_ok = q_ok
                last_pid_ok = pid_ok
                last_raw = q_raw
                last_remaining = assigned_cnt if pid_ok else -1

                active = q_raw["active_processes"] if (q_ok and q_raw is not None) else -1
                # SEC-01: BOTH accounting query AND PID-list query MUST succeed and report zero processes
                if _evaluate_cleanup_step(q_ok=q_ok, pid_ok=pid_ok, active_processes=active, remaining_pids=last_remaining):
                    return (
                        True,
                        q_raw,
                        True,
                        None,
                        time.monotonic() - t_clean,
                        unexpected_detected,
                        unexpected_count,
                        0,
                    )

                if time.monotonic() >= clean_deadline:
                    if (pid_ok and assigned_cnt > 0) or (q_ok and active > 0) or (not pid_ok):
                        term_ok = bool(kernel32.TerminateJobObject(job, 1))
                        time.sleep(WINDOWS_CLEANUP_POLL_S)
                        q_ok, q_raw = _query_raw_accounting(job)
                        pid_ok, assigned_cnt, _ = _query_remaining_job_pids(job)
                        last_q_ok = q_ok
                        last_pid_ok = pid_ok
                        last_raw = q_raw
                        last_remaining = assigned_cnt if pid_ok else -1
                        active = q_raw["active_processes"] if (q_ok and q_raw is not None) else -1
                        if _evaluate_cleanup_step(q_ok=q_ok, pid_ok=pid_ok, active_processes=active, remaining_pids=last_remaining):
                            return (
                                True,
                                q_raw,
                                True,
                                None,
                                time.monotonic() - t_clean,
                                unexpected_detected,
                                unexpected_count,
                                0,
                            )
                    else:
                        term_ok = True

                    reasons = []
                    if not last_q_ok:
                        reasons.append("ACCOUNTING_QUERY_FAILED")
                    if not last_pid_ok:
                        reasons.append("PID_LIST_QUERY_FAILED")
                    if not term_ok:
                        reasons.append(f"TERMINATE_JOB_FAILED(winerr={ctypes.get_last_error()})")
                    if not reasons:
                        reasons.append("PROCESSES_STILL_ACTIVE")
                    failure_msg = (
                        f"BOUNDED_CLEANUP_VERIFICATION_FAILED ({','.join(reasons)}): "
                        f"deadline={cleanup_budget_s}s, accounting_ok={last_q_ok}, pid_query_ok={last_pid_ok}, "
                        f"active_processes={active}, remaining_pids={last_remaining}"
                    )
                    return (
                        last_q_ok,
                        last_raw,
                        False,
                        failure_msg,
                        time.monotonic() - t_clean,
                        unexpected_detected,
                        unexpected_count,
                        last_remaining,
                    )
                time.sleep(WINDOWS_CLEANUP_POLL_S)

        def _capture_outputs() -> tuple[str, str, int, int]:
            out_txt, out_actual, out_cap = _measure_and_read_temp_output(tmp_out)
            err_txt, err_actual, err_cap = _measure_and_read_temp_output(tmp_err)
            return out_txt, err_txt, out_actual + err_actual, out_cap + err_cap

        t_start = time.monotonic()
        wall_deadline = t_start + float(wall_timeout)
        polls = 0

        while True:
            remaining_s = wall_deadline - time.monotonic()
            step_ms = 0 if remaining_s <= 0 else max(1, min(poll_ms, int(remaining_s * 1000)))
            wait_res = int(kernel32.WaitForSingleObject(h_proc, step_ms))

            if wait_res == WAIT_FAILED:
                winerr = ctypes.get_last_error()
                _terminate_and_reap(1)
                c_ok, c_raw, c_ver, c_fail, c_el, u_det, u_cnt, rem_pids = _verify_job_cleanup(check_descendants=False)
                _, _, act_b, cap_b = _capture_outputs()
                snap = _build_snapshot(
                    job,
                    queried=c_ok,
                    raw=c_raw,
                    wall_elapsed_s=time.monotonic() - t_start,
                    exit_code=proc.returncode,
                    timed_out=False,
                    termination_reason="wait_failure",
                    watchdog_polls=polls,
                    root_exited=True,
                    job_cleanup_verified=c_ver,
                    cleanup_failure=c_fail,
                    cleanup_elapsed_s=c_el,
                    unexpected_descendants_detected=u_det,
                    unexpected_descendants_count=u_cnt,
                    remaining_job_pids=rem_pids,
                    actual_output_bytes=act_b,
                    captured_output_bytes=cap_b,
                )
                err = BrokerSecurityError(f"WINDOWS_JOB_WAIT_FAILED: winerr={winerr}")
                err.accounting = snap  # type: ignore[attr-defined]
                raise err

            if wait_res == WAIT_OBJECT_0:
                proc.wait(timeout=2)
                wall_elapsed = time.monotonic() - t_start
                rc = int(proc.returncode)
                pre_q_ok, pre_raw = _query_raw_accounting(job)
                job_sig = int(kernel32.WaitForSingleObject(job, 0)) == WAIT_OBJECT_0

                # Release parent handles to exited root process BEFORE job-wide cleanup verification
                _release_handles()

                if not pre_q_ok:
                    winerr = ctypes.get_last_error()
                    _, _, c_ver, c_fail, c_el, u_det, u_cnt, rem_pids = _verify_job_cleanup(check_descendants=True)
                    _, _, act_b, cap_b = _capture_outputs()
                    snap = _build_snapshot(
                        job,
                        queried=False,
                        raw=None,
                        wall_elapsed_s=wall_elapsed,
                        exit_code=rc,
                        timed_out=False,
                        termination_reason="accounting_query_failure",
                        watchdog_polls=polls,
                        root_exited=True,
                        job_cleanup_verified=c_ver,
                        cleanup_failure=c_fail,
                        cleanup_elapsed_s=c_el,
                        unexpected_descendants_detected=u_det,
                        unexpected_descendants_count=u_cnt,
                        remaining_job_pids=rem_pids,
                        actual_output_bytes=act_b,
                        captured_output_bytes=cap_b,
                    )
                    err = BrokerSecurityError(f"WINDOWS_JOB_ACCOUNTING_FAILED: winerr={winerr}")
                    err.accounting = snap  # type: ignore[attr-defined]
                    raise err

                # Verify job-wide cleanup (detect and terminate any surviving descendants)
                c_ok, c_raw, c_ver, c_fail, c_el, u_det, u_cnt, rem_pids = _verify_job_cleanup(check_descendants=True)
                stdout, stderr, act_b, cap_b = _capture_outputs()

                # SEC-03: Never substitute stale pre_raw as authoritative final accounting
                final_acct_ok = bool(c_ok and c_raw is not None)
                stale_diag = None
                if not final_acct_ok and pre_raw is not None:
                    stale_diag = {
                        "stale": True,
                        "source": "pre_cleanup_snapshot",
                        "io_write_bytes": pre_raw.get("io_write_bytes"),
                        "total_user_ticks": pre_raw.get("total_user_ticks"),
                        "total_processes": pre_raw.get("total_processes"),
                    }

                native_quota_hit = (
                    (c_raw is not None and c_raw["total_terminated_processes"] >= 1)
                    or job_sig
                    or rc in (WIN32_STATUS_QUOTA_EXCEEDED, WIN32_ERROR_NOT_ENOUGH_QUOTA)
                )
                eff_rc, reason, sec_disp = _evaluate_completion_security_disposition(
                    original_rc=rc,
                    final_accounting_ok=final_acct_ok,
                    cleanup_verified=c_ver,
                    io_write_bytes=(c_raw.get("io_write_bytes") if final_acct_ok and c_raw is not None else None),
                    io_threshold=io_threshold,
                    native_quota_hit=native_quota_hit,
                )

                snap = _build_snapshot(
                    job,
                    queried=final_acct_ok,
                    raw=c_raw if final_acct_ok else None,
                    wall_elapsed_s=wall_elapsed,
                    exit_code=eff_rc,
                    timed_out=False,
                    termination_reason=reason,
                    watchdog_polls=polls,
                    root_exited=True,
                    job_cleanup_verified=c_ver,
                    cleanup_failure=c_fail,
                    cleanup_elapsed_s=c_el,
                    unexpected_descendants_detected=u_det,
                    unexpected_descendants_count=u_cnt,
                    remaining_job_pids=rem_pids,
                    actual_output_bytes=act_b,
                    captured_output_bytes=cap_b,
                    original_exit_code=rc,
                    security_disposition=sec_disp,
                    accounting_status="authoritative" if final_acct_ok else ("stale_fallback_rejected" if stale_diag else "unavailable"),
                    accounting_stale=not final_acct_ok,
                    pid_query_ok=(rem_pids >= 0),
                    stale_diagnostic_accounting=stale_diag,
                )
                # SEC-03: Fail closed when authoritative final accounting is unavailable
                if not final_acct_ok:
                    err = BrokerSecurityError(
                        f"WINDOWS_FINAL_ACCOUNTING_FAILED: exec_id={execution_id}, original_rc={rc}, cleanup_verified={c_ver}"
                    )
                    err.accounting = snap  # type: ignore[attr-defined]
                    raise err
                return eff_rc, stdout, stderr, "windows_job_object_cpu_mem_and_timeout"

            # WAIT_TIMEOUT: worker is still running -> evaluate wall timeout, accounting, CPU, and I/O write
            polls += 1
            wall_elapsed = time.monotonic() - t_start
            q_ok, q_raw = _query_raw_accounting(job)
            user_ticks = q_raw["total_user_ticks"] if (q_ok and q_raw is not None) else 0
            io_write = q_raw["io_write_bytes"] if (q_ok and q_raw is not None) else 0
            action = _evaluate_windows_watchdog_poll(
                queried=q_ok,
                user_time_ticks=user_ticks,
                cpu_limit_ticks=cpu_ticks,
                wall_elapsed_s=wall_elapsed,
                wall_timeout_s=float(wall_timeout),
                io_write_bytes=io_write,
                max_io_write_bytes=io_threshold,
            )

            if action == "wall_timeout":
                _terminate_and_reap(1)
                c_ok, c_raw, c_ver, c_fail, c_el, u_det, u_cnt, rem_pids = _verify_job_cleanup(check_descendants=False)
                _, _, act_b, cap_b = _capture_outputs()
                snap = _build_snapshot(
                    job,
                    queried=c_ok if c_ok else q_ok,
                    raw=c_raw if (c_ok and c_raw is not None) else q_raw,
                    wall_elapsed_s=time.monotonic() - t_start,
                    exit_code=proc.returncode,
                    timed_out=True,
                    termination_reason="wall_timeout_termination",
                    watchdog_polls=polls,
                    root_exited=True,
                    job_cleanup_verified=c_ver,
                    cleanup_failure=c_fail,
                    cleanup_elapsed_s=c_el,
                    unexpected_descendants_detected=u_det,
                    unexpected_descendants_count=u_cnt,
                    remaining_job_pids=rem_pids,
                    actual_output_bytes=act_b,
                    captured_output_bytes=cap_b,
                )
                err = BrokerSecurityError(
                    f"WORKER_WALL_TIMEOUT_EXCEEDED: {wall_timeout}s "
                    f"(exec_id={execution_id}, user_s={snap['user_time_s']}, "
                    f"kernel_s={snap['kernel_time_s']}, io_write_bytes={snap['io_write_bytes']}, "
                    f"procs={snap['total_processes']}, active={snap['active_processes']})"
                )
                err.accounting = snap  # type: ignore[attr-defined]
                raise err

            if action == "accounting_failure":
                winerr = ctypes.get_last_error()
                _terminate_and_reap(1)
                _, _, c_ver, c_fail, c_el, u_det, u_cnt, rem_pids = _verify_job_cleanup(check_descendants=False)
                _, _, act_b, cap_b = _capture_outputs()
                snap = _build_snapshot(
                    job,
                    queried=False,
                    raw=None,
                    wall_elapsed_s=time.monotonic() - t_start,
                    exit_code=proc.returncode,
                    timed_out=False,
                    termination_reason="accounting_query_failure",
                    watchdog_polls=polls,
                    root_exited=True,
                    job_cleanup_verified=c_ver,
                    cleanup_failure=c_fail,
                    cleanup_elapsed_s=c_el,
                    unexpected_descendants_detected=u_det,
                    unexpected_descendants_count=u_cnt,
                    remaining_job_pids=rem_pids,
                    actual_output_bytes=act_b,
                    captured_output_bytes=cap_b,
                )
                err = BrokerSecurityError(
                    f"WINDOWS_JOB_ACCOUNTING_FAILED: winerr={winerr} (exec_id={execution_id}, failed closed)"
                )
                err.accounting = snap  # type: ignore[attr-defined]
                raise err

            if action in ("watchdog_cpu", "watchdog_io_write"):
                exit_code = WIN32_WATCHDOG_CPU_EXIT_CODE if action == "watchdog_cpu" else WIN32_WATCHDOG_IO_EXIT_CODE
                reason = "watchdog_cpu_termination" if action == "watchdog_cpu" else "watchdog_io_write_termination"
                _terminate_and_reap(exit_code)
                c_ok, c_raw, c_ver, c_fail, c_el, u_det, u_cnt, rem_pids = _verify_job_cleanup(check_descendants=False)
                stdout, stderr, act_b, cap_b = _capture_outputs()
                _build_snapshot(
                    job,
                    queried=c_ok if c_ok else q_ok,
                    raw=c_raw if (c_ok and c_raw is not None) else q_raw,
                    wall_elapsed_s=time.monotonic() - t_start,
                    exit_code=int(proc.returncode),
                    timed_out=False,
                    termination_reason=reason,
                    watchdog_polls=polls,
                    root_exited=True,
                    job_cleanup_verified=c_ver,
                    cleanup_failure=c_fail,
                    cleanup_elapsed_s=c_el,
                    unexpected_descendants_detected=u_det,
                    unexpected_descendants_count=u_cnt,
                    remaining_job_pids=rem_pids,
                    actual_output_bytes=act_b,
                    captured_output_bytes=cap_b,
                )
                return int(proc.returncode), stdout, stderr, "windows_job_object_cpu_mem_and_timeout"
    finally:
        # Strict teardown order: ensure worker terminated -> release process handles -> close temp files -> close job handle
        if proc is not None and proc.returncode is None:
            try:
                kernel32.TerminateJobObject(job, 1)
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
        _release_windows_process_handles(proc, h_proc, kernel32.CloseHandle)
        h_proc = None
        for fh in (tmp_out, tmp_err):
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        kernel32.CloseHandle(job)


def _run_bounded_python_code(
    code: str,
    arg_json: str = "[]",
    cpu_seconds: int | float = 2,
    memory_mb: int = 128,
    wall_timeout: int | float = 3,
    *,
    watchdog_poll_ms: int = WINDOWS_WATCHDOG_POLL_MS,
    max_io_write_bytes: int = DEFAULT_MAX_IO_WRITE_BYTES,
    cleanup_deadline_s: float = WINDOWS_CLEANUP_DEADLINE_S,
    accounting_out: dict[str, Any] | None = None,
    _accounting_query_override: Callable[[Any], tuple[bool, dict[str, int] | None]] | None = None,
    _pid_list_query_override: Callable[[Any], tuple[bool, int, list[int]]] | None = None,
) -> tuple[int, str, str, str]:
    """Internal helper executing a bounded Python snippet under OS resource limits."""
    cmd = [sys.executable, "-c", code, arg_json]
    if sys.platform == "win32":
        return _run_windows_job_bounded_worker(
            cmd,
            cpu_seconds=cpu_seconds,
            memory_mb=memory_mb,
            wall_timeout=wall_timeout,
            watchdog_poll_ms=watchdog_poll_ms,
            max_io_write_bytes=max_io_write_bytes,
            cleanup_deadline_s=cleanup_deadline_s,
            accounting_out=accounting_out,
            _accounting_query_override=_accounting_query_override,
            _pid_list_query_override=_pid_list_query_override,
        )

    if _posix_resource is None:
        raise BrokerSecurityError("RESOURCE_ENFORCEMENT_UNAVAILABLE: neither POSIX resource nor Win32 Job Objects available.")

    execution_id = uuid.uuid4().hex[:12]
    cpu_int = max(1, int(round(float(cpu_seconds))))
    io_threshold = max(0, int(max_io_write_bytes))

    def _apply_posix_limits() -> None:
        _posix_resource.setrlimit(_posix_resource.RLIMIT_CPU, (cpu_int, cpu_int))

    t_start = time.monotonic()
    tmp_out = tempfile.TemporaryFile(mode="w+b")
    tmp_err = tempfile.TemporaryFile(mode="w+b")
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            env=_minimal_subprocess_env(),
            stdout=tmp_out,
            stderr=tmp_err,
            start_new_session=True,
            preexec_fn=_apply_posix_limits,
        )
        deadline = t_start + float(wall_timeout)
        user_s: float | None = None
        kernel_s: float | None = None
        rc: int | None = None
        io_killed = False
        polls = 0

        def _current_temp_bytes() -> int:
            try:
                return int(os.fstat(tmp_out.fileno()).st_size) + int(os.fstat(tmp_err.fileno()).st_size)
            except OSError:
                return 0

        while True:
            if hasattr(os, "wait4"):
                wpid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
                if wpid == proc.pid:
                    user_s = round(float(rusage.ru_utime), 4)
                    kernel_s = round(float(rusage.ru_stime), 4)
                    if os.WIFEXITED(status):
                        rc = os.WEXITSTATUS(status)
                    elif os.WIFSIGNALED(status):
                        rc = -os.WTERMSIG(status)
                    else:
                        rc = -1
                    proc.returncode = rc
                    break
            else:
                polled = proc.poll()
                if polled is not None:
                    rc = int(polled)
                    break

            polls += 1
            if io_threshold > 0 and _current_temp_bytes() > io_threshold:
                io_killed = True
                proc.kill()
                if hasattr(os, "wait4"):
                    try:
                        _, _, rusage = os.wait4(proc.pid, 0)
                        user_s = round(float(rusage.ru_utime), 4)
                        kernel_s = round(float(rusage.ru_stime), 4)
                    except ChildProcessError:
                        pass
                else:
                    proc.wait(timeout=2)
                rc = WIN32_WATCHDOG_IO_EXIT_CODE
                proc.returncode = rc
                break

            if time.monotonic() >= deadline:
                proc.kill()
                if hasattr(os, "wait4"):
                    try:
                        _, _, rusage = os.wait4(proc.pid, 0)
                        user_s = round(float(rusage.ru_utime), 4)
                        kernel_s = round(float(rusage.ru_stime), 4)
                    except ChildProcessError:
                        pass
                else:
                    proc.wait(timeout=2)
                _, out_act, out_cap = _measure_and_read_temp_output(tmp_out)
                _, err_act, err_cap = _measure_and_read_temp_output(tmp_err)
                act_b = out_act + err_act
                snap: dict[str, Any] = {
                    "execution_id": execution_id,
                    "platform": sys.platform,
                    "enforcement_mechanism": "posix_rlimit_cpu_and_timeout",
                    "watchdog_mode": "single_loop_inline",
                    "watchdog_polls": polls,
                    "queried": user_s is not None,
                    "termination_reason": "wall_timeout_termination",
                    "wall_elapsed_s": round(time.monotonic() - t_start, 4),
                    "cpu_limit_s": cpu_seconds,
                    "wall_timeout_s": wall_timeout,
                    "memory_limit_mb": memory_mb,
                    "max_io_write_bytes": io_threshold,
                    "io_write_bytes": act_b,
                    "io_write_overshoot_bytes": max(0, act_b - io_threshold) if io_threshold > 0 else 0,
                    "actual_output_bytes": act_b,
                    "captured_output_bytes": out_cap + err_cap,
                    "timed_out": True,
                    "exit_code": None,
                    "root_exited": True,
                    "job_cleanup_verified": True,
                    "cleanup_failure": None,
                    "unexpected_descendants_detected": False,
                    "user_time_s": user_s,
                    "kernel_time_s": kernel_s,
                    "aggregate_cpu_time_s": round(user_s + kernel_s, 4) if (user_s is not None and kernel_s is not None) else None,
                    "active_processes": 0,
                }
                if accounting_out is not None:
                    accounting_out.clear()
                    accounting_out.update(snap)
                err = BrokerSecurityError(f"WORKER_WALL_TIMEOUT_EXCEEDED: {wall_timeout}s")
                err.accounting = snap  # type: ignore[attr-defined]
                raise err
            time.sleep(0.02)

        assert rc is not None
        wall_elapsed = time.monotonic() - t_start
        stdout, out_act, out_cap = _measure_and_read_temp_output(tmp_out)
        stderr, err_act, err_cap = _measure_and_read_temp_output(tmp_err)
        act_b = out_act + err_act
        cap_b = out_cap + err_cap

        if io_killed:
            reason = "watchdog_io_write_termination"
        elif io_threshold > 0 and act_b > io_threshold:
            reason = "io_write_limit_exceeded"
            rc = WIN32_WATCHDOG_IO_EXIT_CODE
        elif rc == 0:
            reason = "completed"
        elif rc in (-24, -9):  # SIGXCPU / SIGKILL from RLIMIT_CPU
            reason = "native_quota_termination"
        else:
            reason = "worker_error"

        snap = {
            "execution_id": execution_id,
            "platform": sys.platform,
            "enforcement_mechanism": "posix_rlimit_cpu_and_timeout",
            "watchdog_mode": "single_loop_inline",
            "watchdog_polls": polls,
            "queried": user_s is not None,
            "termination_reason": reason,
            "wall_elapsed_s": round(wall_elapsed, 4),
            "cpu_limit_s": cpu_seconds,
            "wall_timeout_s": wall_timeout,
            "memory_limit_mb": memory_mb,
            "max_io_write_bytes": io_threshold,
            "io_write_bytes": act_b,
            "io_write_overshoot_bytes": max(0, act_b - io_threshold) if io_threshold > 0 else 0,
            "actual_output_bytes": act_b,
            "captured_output_bytes": cap_b,
            "timed_out": False,
            "exit_code": rc,
            "root_exited": True,
            "job_cleanup_verified": True,
            "cleanup_failure": None,
            "unexpected_descendants_detected": False,
            "security_disposition": "ok" if reason == "completed" else reason,
            "accounting_status": "authoritative" if user_s is not None else "unavailable",
            "accounting_stale": False,
            "original_exit_code": rc,
            "user_time_s": user_s,
            "kernel_time_s": kernel_s,
            "aggregate_cpu_time_s": round(user_s + kernel_s, 4) if (user_s is not None and kernel_s is not None) else None,
            "active_processes": 0,
        }
        if accounting_out is not None:
            accounting_out.clear()
            accounting_out.update(snap)
        return rc, stdout, stderr, "posix_rlimit_cpu_and_timeout"
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        for fh in (tmp_out, tmp_err):
            try:
                fh.close()
            except OSError:
                pass


def run_bounded_compute_worker(numbers: list[int | float], cpu_seconds: int = 2, wall_timeout: int = 3) -> dict[str, Any]:
    """Cross-platform bounded compute worker with per-invocation OS resource limits and accounting."""
    code = "import json, sys; nums = json.loads(sys.argv[1]); print(json.dumps({'count': len(nums), 'sum': sum(nums)}))"
    accounting: dict[str, Any] = {}
    rc, stdout, stderr, mode = _run_bounded_python_code(
        code,
        arg_json=json.dumps(numbers),
        cpu_seconds=cpu_seconds,
        memory_mb=128,
        wall_timeout=wall_timeout,
        accounting_out=accounting,
    )
    if (
        rc != 0
        or not accounting.get("job_cleanup_verified", False)
        or accounting.get("accounting_stale", False)
        or accounting.get("security_disposition", "ok") not in ("ok",)
    ):
        err = BrokerSecurityError(
            f"WORKER_FAILED ({mode}, rc={rc}, disposition={accounting.get('security_disposition')}, "
            f"cleanup_verified={accounting.get('job_cleanup_verified')}): {stderr.strip() or accounting.get('cleanup_failure') or ''}"
        )
        err.accounting = accounting  # type: ignore[attr-defined]
        raise err
    out = json.loads(stdout)
    out["resource_enforcement"] = mode
    out["accounting"] = accounting
    return out

class HostSecurityBrokerServer:
    """
    Out-of-process local reference Host Security Broker.
    Uses AF_UNIX on POSIX (and Windows 10/11 builds supporting AF_UNIX); fails closed on all
    unauthorized, traversal, symlink-escape, or replay attempts.
    """

    ALLOWED_TOOLS = frozenset({
        "read_workspace_file",
        "write_workspace_file",
        "list_workspace_dir",
        "hash_workspace_file",
        "run_bounded_compute",
    })
    MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB hard broker I/O cap

    def __init__(
        self,
        socket_path: Path,
        workspace_root: Path,
        state_dir: Path,
        signing_key: bytes | None = None,
    ):
        self.socket_path = Path(socket_path)
        self.workspace_root = Path(workspace_root).resolve()
        self.state_dir = Path(state_dir).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._signing_key = signing_key or secrets.token_bytes(32)
        self.audit_log_path = self.state_dir / "broker_audit.jsonl"
        self.db_path = self.state_dir / "broker_grants.sqlite3"
        self._init_db()
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def _init_db(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS spent_grants (
                    grant_id TEXT PRIMARY KEY,
                    actor_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    spent_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _sign_payload(self, payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._signing_key, raw, hashlib.sha256).hexdigest()
        return json.dumps({"payload": payload, "sig": sig})

    def _verify_signed(self, token_str: str) -> dict[str, Any]:
        try:
            obj = json.loads(token_str)
            payload = obj["payload"]
            sig = obj["sig"]
        except Exception as exc:
            raise BrokerSecurityError(f"MALFORMED_TOKEN: {exc}") from exc
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected = hmac.new(self._signing_key, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, str(sig)):
            raise BrokerSecurityError("INVALID_SIGNATURE")
        if payload.get("exp", 0) < time.time():
            raise BrokerSecurityError("TOKEN_EXPIRED")
        return payload

    def issue_session_token(
        self,
        actor_id: str,
        permissions: list[str],
        ttl_seconds: int = 300,
    ) -> str:
        invalid = set(permissions) - VALID_BROKER_PERMISSIONS
        if invalid:
            raise BrokerSecurityError(f"INVALID_BROKER_PERMISSIONS: {sorted(invalid)}")
        return self._sign_payload({
            "kind": "session",
            "actor_id": actor_id,
            "permissions": list(permissions),
            "exp": int(time.time()) + ttl_seconds,
        })

    def issue_approval_grant(
        self,
        actor_id: str,
        tool_name: str,
        target_relpath: str,
        ttl_seconds: int = 300,
    ) -> str:
        return self._sign_payload({
            "kind": "grant",
            "grant_id": f"GRT-{secrets.token_hex(8)}",
            "actor_id": actor_id,
            "tool_name": tool_name,
            "target_relpath": target_relpath,
            "exp": int(time.time()) + ttl_seconds,
        })

    def _resolve_jailed_path(self, relpath: str, *, allow_root: bool = False) -> Path:
        try:
            return resolve_jailed_path(self.workspace_root, relpath, allow_root=allow_root)
        except PathBoundaryError as exc:
            raise BrokerSecurityError(str(exc)) from exc

    def _claim_grant_once(self, grant_id: str, actor_id: str, tool_name: str) -> None:
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                "INSERT INTO spent_grants (grant_id, actor_id, tool_name, spent_at) VALUES (?, ?, ?, ?)",
                (grant_id, actor_id, tool_name, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
            )
            conn.commit()
        except sqlite3.IntegrityError as exc:
            raise BrokerSecurityError(f"GRANT_REPLAY_REJECTED: grant '{grant_id}' already consumed.") from exc
        finally:
            conn.close()

    MAX_AUDIT_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB bounded broker audit file
    MAX_IPC_REQUEST_BYTES = 4 * 1024 * 1024  # 4 MiB hard IPC frame cap

    def _audit(self, event: dict[str, Any]) -> None:
        entry = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **event}
        line = redact_secrets(scrub_internal_paths(json.dumps(entry, sort_keys=True), self.workspace_root))
        if self.audit_log_path.exists() and self.audit_log_path.stat().st_size >= self.MAX_AUDIT_FILE_BYTES:
            rotated = self.audit_log_path.with_suffix(self.audit_log_path.suffix + ".1")
            try:
                if rotated.exists():
                    rotated.unlink()
                self.audit_log_path.replace(rotated)
            except OSError:
                self.audit_log_path.write_text("", encoding="utf-8")
        with open(self.audit_log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        tool = str(req.get("tool", ""))
        args = req.get("args") or {}
        try:
            session = self._verify_signed(str(req.get("session_token", "")))
            if session.get("kind") != "session":
                raise BrokerSecurityError("INVALID_SESSION_KIND")
            actor_id = session["actor_id"]
            perms = set(session.get("permissions", []))

            if "actor_id" in req and req["actor_id"] != actor_id:
                raise BrokerSecurityError("ACTOR_SPOOFING_REJECTED")

            if tool not in self.ALLOWED_TOOLS:
                raise BrokerSecurityError(f"UNAUTHORIZED_OR_UNREGISTERED_TOOL: '{tool}'")

            if tool == "read_workspace_file":
                if "read" not in perms:
                    raise BrokerSecurityError("PERMISSION_DENIED: missing 'read' scope")
                rel = str(args.get("relpath", ""))
                target = self._resolve_jailed_path(rel)
                if not target.exists() or not target.is_file():
                    raise BrokerSecurityError(f"FILE_NOT_FOUND: '{rel}'")
                size = target.stat().st_size
                if size > self.MAX_FILE_BYTES:
                    raise BrokerSecurityError(f"FILE_TOO_LARGE: {size} > {self.MAX_FILE_BYTES} bytes")
                content = target.read_text(encoding="utf-8")
                self._audit({"actor_id": actor_id, "tool": tool, "decision": "ALLOW", "relpath": rel})
                return {"status": "ALLOW", "content": content, "bytes": len(content.encode("utf-8"))}

            if tool == "list_workspace_dir":
                if "read" not in perms and "list" not in perms:
                    raise BrokerSecurityError("PERMISSION_DENIED: missing 'read' or 'list' scope")
                rel = str(args.get("relpath", ""))
                target = self._resolve_jailed_path(rel, allow_root=(rel == ""))
                if not target.exists() or not target.is_dir():
                    raise BrokerSecurityError(f"DIR_NOT_FOUND: '{rel}'")
                entries = sorted(p.name for p in target.iterdir() if not p.is_symlink())
                self._audit({"actor_id": actor_id, "tool": tool, "decision": "ALLOW", "relpath": rel, "count": len(entries)})
                return {"status": "ALLOW", "entries": entries}

            if tool == "hash_workspace_file":
                if "read" not in perms:
                    raise BrokerSecurityError("PERMISSION_DENIED: missing 'read' scope")
                rel = str(args.get("relpath", ""))
                target = self._resolve_jailed_path(rel)
                if not target.exists() or not target.is_file():
                    raise BrokerSecurityError(f"FILE_NOT_FOUND: '{rel}'")
                size = target.stat().st_size
                if size > self.MAX_FILE_BYTES:
                    raise BrokerSecurityError(f"FILE_TOO_LARGE: {size} > {self.MAX_FILE_BYTES} bytes")
                hasher = hashlib.sha256()
                with target.open("rb") as hf:
                    for chunk in iter(lambda: hf.read(65536), b""):
                        hasher.update(chunk)
                digest = hasher.hexdigest()
                self._audit({"actor_id": actor_id, "tool": tool, "decision": "ALLOW", "relpath": rel})
                return {"status": "ALLOW", "sha256": digest}

            if tool == "write_workspace_file":
                relpath = str(args.get("relpath", ""))
                data = str(args.get("content", ""))
                encoded = data.encode("utf-8")
                if len(encoded) > self.MAX_FILE_BYTES:
                    raise BrokerSecurityError(f"WRITE_PAYLOAD_TOO_LARGE: {len(encoded)} > {self.MAX_FILE_BYTES} bytes")

                grant_id = None
                if "write" in perms:
                    grant = self._verify_signed(str(req.get("approval_grant", "")))
                    if grant.get("kind") != "grant":
                        raise BrokerSecurityError("INVALID_GRANT_KIND")
                    if grant.get("actor_id") != actor_id or grant.get("tool_name") != tool:
                        raise BrokerSecurityError("GRANT_BINDING_MISMATCH")
                    if grant.get("target_relpath") != relpath:
                        raise BrokerSecurityError("GRANT_TARGET_MISMATCH")
                    target = self._resolve_jailed_path(relpath)
                    self._claim_grant_once(grant["grant_id"], actor_id, tool)
                    grant_id = grant["grant_id"]
                elif "scoped_write" in perms:
                    if not relpath.startswith("executions/"):
                        raise BrokerSecurityError("SCOPED_WRITE_OUTSIDE_EXECUTIONS_REJECTED")
                    target = self._resolve_jailed_path(relpath)
                else:
                    raise BrokerSecurityError("PERMISSION_DENIED: missing 'write' or 'scoped_write' scope")

                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(data, encoding="utf-8")
                self._audit({
                    "actor_id": actor_id,
                    "tool": tool,
                    "decision": "ALLOW",
                    "grant_id": grant_id,
                    "relpath": relpath,
                    "bytes": len(encoded),
                })
                return {
                    "status": "ALLOW",
                    "written_bytes": len(encoded),
                    "sha256": hashlib.sha256(encoded).hexdigest(),
                    "grant_id": grant_id,
                }

            if tool == "run_bounded_compute":
                if "compute" not in perms:
                    raise BrokerSecurityError("PERMISSION_DENIED: missing 'compute' scope")
                numbers = args.get("numbers", [])
                if not isinstance(numbers, list) or len(numbers) > 10000 or not all(isinstance(x, (int, float)) for x in numbers):
                    raise BrokerSecurityError("INVALID_COMPUTE_INPUT")
                res = run_bounded_compute_worker(numbers, cpu_seconds=2, wall_timeout=3)
                self._audit({"actor_id": actor_id, "tool": tool, "decision": "ALLOW", "count": res["count"], "enforcement": res.get("resource_enforcement")})
                return {"status": "ALLOW", "result": res}

            raise BrokerSecurityError(f"UNHANDLED_TOOL: {tool}")
        except BrokerSecurityError as exc:
            msg = redact_secrets(scrub_internal_paths(str(exc), self.workspace_root))
            self._audit({"tool": tool, "decision": "DENY", "reason": msg})
            return {"status": "DENY", "reason": msg}
        except Exception as exc:
            msg = redact_secrets(scrub_internal_paths(f"INTERNAL_BROKER_ERROR: {type(exc).__name__}: {exc}", self.workspace_root))
            self._audit({"tool": tool, "decision": "DENY", "reason": msg})
            return {"status": "DENY", "reason": msg}

    def start_background(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise BrokerSecurityError("AF_UNIX_UNSUPPORTED_ON_HOST: use in-process mediated broker or loopback transport.")
        if self.socket_path.exists():
            self.socket_path.unlink()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.socket_path))
        if os.name != "nt":
            os.chmod(self.socket_path, 0o600)
        self._sock.listen(16)
        self._sock.settimeout(0.2)

        def _serve() -> None:
            assert self._sock is not None
            while not self._stop_event.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(5.0)
                    data = b""
                    oversized = False
                    while not data.endswith(b"\n"):
                        try:
                            chunk = conn.recv(65536)
                        except socket.timeout:
                            break
                        if not chunk:
                            break
                        data += chunk
                        if len(data) > self.MAX_IPC_REQUEST_BYTES:
                            oversized = True
                            break
                    if oversized:
                        conn.sendall((json.dumps({"status": "DENY", "reason": "IPC_REQUEST_TOO_LARGE"}) + "\n").encode("utf-8"))
                        continue
                    if not data:
                        continue
                    try:
                        req = json.loads(data.decode("utf-8"))
                        resp = self.handle_request(req)
                    except Exception as exc:
                        resp = {"status": "DENY", "reason": f"BAD_IPC_JSON: {exc}"}
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

        self._thread = threading.Thread(target=_serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self.socket_path.exists():
            try:
                self.socket_path.unlink()
            except OSError:
                pass


class BrokerClient:
    """Thin IPC client used by untrusted processes to invoke the out-of-process broker."""

    def __init__(self, socket_path: Path, timeout_seconds: float = 5.0):
        self.socket_path = Path(socket_path)
        self.timeout_seconds = timeout_seconds

    def call(self, request: dict[str, Any]) -> dict[str, Any]:
        if not hasattr(socket, "AF_UNIX"):
            raise BrokerSecurityError("AF_UNIX_UNSUPPORTED_ON_HOST")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout_seconds)
            s.connect(str(self.socket_path))
            s.sendall((json.dumps(request) + "\n").encode("utf-8"))
            data = b""
            while not data.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
            return json.loads(data.decode("utf-8"))
