"""
OIS Shared Execution Core v0.2.1 — Append-Only Execution History & Artifact Lineage (Hardened).
Addresses CORE-CHG-004 and v0.2.1 safe-ID & duplicate-name lookup hardening.

Repairs from v0.2:
  - Strictly validates `execution_id` with `validate_safe_id` before creating directories.
  - Preserves all snapshot hashes per pass without silently overwriting when duplicate
    `logical_name` entries occur in the same pass (`pre_validation_hashes_all` preserves
    every `(snapshot_id, logical_name, sha256)` entry alongside `duplicate_logical_names`).
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

from .identifiers import validate_safe_id


@dataclass(frozen=True)
class SnapshotRecord:
    snapshot_id: str
    pass_number: int
    role: str  # "input", "generated_artifact", "corrected_artifact"
    logical_name: str
    sha256: str
    size_bytes: int
    parent_snapshot_id: str | None
    cas_relpath: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CorrectionRecord:
    correction_id: str
    pass_number: int
    motivating_validation_id: str
    motivating_failures: list[str]
    applicable_requirements: list[str]
    authorized_by: str
    authorization_basis: str
    proposed_actions: list[str]
    parent_pass: int
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AppendOnlyHistoryStore:
    """
    Local content-addressed, software-enforced append-only execution history store.
    """

    def __init__(self, store_root: Path, execution_id: str, retention_policy: dict[str, Any] | None = None):
        self.execution_id = validate_safe_id(execution_id, "execution_id")
        self.store_root = Path(store_root)
        self.objects_dir = self.store_root / "objects" / "sha256"
        self.exec_dir = self.store_root / "executions" / self.execution_id
        self.passes_dir = self.exec_dir / "passes"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.passes_dir.mkdir(parents=True, exist_ok=True)
        self.retention_policy = retention_policy or {
            "mode": "local_reference_append_only",
            "tamper_proof_claimed": False,
            "retention_days": 90,
            "deduplication": "sha256_content_addressed",
        }
        self._snapshots: dict[str, SnapshotRecord] = {}
        self._manifest_path = self.exec_dir / "manifest.json"
        if not self._manifest_path.exists():
            self._write_manifest({
                "execution_id": self.execution_id,
                "storage_guarantee": "software_enforced_append_only_not_hardware_worm",
                "retention_policy": self.retention_policy,
                "snapshots": [],
                "passes": [],
                "corrections": [],
                "final_disposition": None,
            })
        else:
            # Hydrate existing snapshot counter so re-opened stores never collide snapshot IDs
            existing = self._read_manifest()
            for s in existing.get("snapshots", []):
                self._snapshots[s["snapshot_id"]] = SnapshotRecord(**s)

    def _now(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _read_manifest(self) -> dict[str, Any]:
        return json.loads(self._manifest_path.read_text(encoding="utf-8"))

    def _write_manifest(self, data: dict[str, Any]) -> None:
        self._manifest_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def store_bytes(
        self,
        data: bytes,
        logical_name: str,
        pass_number: int,
        role: str,
        parent_snapshot_id: str | None = None,
    ) -> SnapshotRecord:
        digest = hashlib.sha256(data).hexdigest()
        obj_path = self.objects_dir / digest
        if obj_path.exists():
            existing_digest = hashlib.sha256(obj_path.read_bytes()).hexdigest()
            if existing_digest != digest:
                raise RuntimeError(f"CAS_INTEGRITY_CORRUPTION: object {digest} hash mismatch ({existing_digest})")
        else:
            obj_path.write_bytes(data)

        snap_id = f"SNAP-{self.execution_id}-P{pass_number:02d}-{digest[:12]}-{len(self._snapshots)+1:03d}"
        rec = SnapshotRecord(
            snapshot_id=snap_id,
            pass_number=pass_number,
            role=role,
            logical_name=logical_name,
            sha256=digest,
            size_bytes=len(data),
            parent_snapshot_id=parent_snapshot_id,
            cas_relpath=f"objects/sha256/{digest}",
            created_at=self._now(),
        )
        self._snapshots[snap_id] = rec
        manifest = self._read_manifest()
        manifest["snapshots"].append(rec.to_dict())
        self._write_manifest(manifest)
        return rec

    def snapshot_file(
        self,
        file_path: Path,
        pass_number: int,
        role: str,
        logical_name: str | None = None,
        parent_snapshot_id: str | None = None,
    ) -> SnapshotRecord:
        data = file_path.read_bytes()
        return self.store_bytes(
            data=data,
            logical_name=logical_name or file_path.name,
            pass_number=pass_number,
            role=role,
            parent_snapshot_id=parent_snapshot_id,
        )

    def read_snapshot_bytes(self, snapshot_id: str) -> bytes:
        manifest = self._read_manifest()
        for s in manifest["snapshots"]:
            if s["snapshot_id"] == snapshot_id:
                obj_path = self.store_root / s["cas_relpath"]
                data = obj_path.read_bytes()
                if hashlib.sha256(data).hexdigest() != s["sha256"]:
                    raise RuntimeError(f"SNAPSHOT_HASH_MISMATCH: {snapshot_id}")
                return data
        raise KeyError(f"Unknown snapshot_id: {snapshot_id}")

    def record_pass(
        self,
        pass_number: int,
        phase: str,
        artifact_snapshots: list[SnapshotRecord],
        validation_results: dict[str, Any],
        correction: CorrectionRecord | None = None,
    ) -> Path:
        pass_file = self.passes_dir / f"pass_{pass_number:03d}.json"
        if pass_file.exists():
            raise FileExistsError(
                f"APPEND_ONLY_VIOLATION: pass_{pass_number:03d}.json already exists and cannot be overwritten."
            )
        # Preserve all logical-name hashes without silent overwrite on duplicate names
        grouped_hashes: dict[str, list[str]] = {}
        for s in artifact_snapshots:
            grouped_hashes.setdefault(s.logical_name, []).append(s.sha256)
        duplicate_names = sorted(k for k, v in grouped_hashes.items() if len(v) > 1)
        pre_val_map = {k: (v[0] if len(v) == 1 else v) for k, v in grouped_hashes.items()}

        record = {
            "execution_id": self.execution_id,
            "pass_number": pass_number,
            "phase": phase,
            "timestamp": self._now(),
            "artifact_snapshots": [s.to_dict() for s in artifact_snapshots],
            "pre_validation_hashes": pre_val_map,
            "pre_validation_hashes_all": [
                {"snapshot_id": s.snapshot_id, "logical_name": s.logical_name, "sha256": s.sha256}
                for s in artifact_snapshots
            ],
            "duplicate_logical_names_in_pass": duplicate_names,
            "validation_results": validation_results,
            "correction": correction.to_dict() if correction else None,
        }
        pass_file.write_text(json.dumps(record, indent=2), encoding="utf-8")

        manifest = self._read_manifest()
        manifest["passes"].append({
            "pass_number": pass_number,
            "phase": phase,
            "pass_file": f"passes/{pass_file.name}",
            "overall_status": validation_results.get("overall_status", "UNKNOWN"),
            "artifact_count": len(artifact_snapshots),
        })
        if correction:
            manifest["corrections"].append(correction.to_dict())
        self._write_manifest(manifest)
        return pass_file

    def record_final_disposition(
        self,
        final_status: str,
        unresolved_deficiencies: list[str],
        execution_receipt: dict[str, Any] | None = None,
    ) -> Path:
        disp_file = self.exec_dir / "final_disposition.json"
        if disp_file.exists():
            raise FileExistsError(
                "APPEND_ONLY_VIOLATION: final_disposition.json already exists and cannot be overwritten."
            )
        payload = {
            "execution_id": self.execution_id,
            "timestamp": self._now(),
            "final_status": final_status,
            "unresolved_deficiencies": unresolved_deficiencies,
            "storage_overhead_bytes": self.compute_storage_overhead_bytes(),
            "execution_receipt": execution_receipt or {},
        }
        disp_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        manifest = self._read_manifest()
        manifest["final_disposition"] = {
            "final_status": final_status,
            "unresolved_count": len(unresolved_deficiencies),
            "file": "final_disposition.json",
        }
        self._write_manifest(manifest)
        return disp_file

    def compute_storage_overhead_bytes(self) -> dict[str, int]:
        unique_cas_bytes = sum(p.stat().st_size for p in self.objects_dir.glob("*") if p.is_file())
        manifest = self._read_manifest()
        logical_bytes = sum(s["size_bytes"] for s in manifest["snapshots"])
        return {
            "logical_snapshot_bytes": logical_bytes,
            "unique_cas_bytes": unique_cas_bytes,
            "deduplication_saved_bytes": max(0, logical_bytes - unique_cas_bytes),
        }

    def get_manifest(self) -> dict[str, Any]:
        return self._read_manifest()


class HistoryAwareCorrectionLoop:
    """
    Preserves original inputs and Pass 0 generated artifacts BEFORE any correction
    runs, snapshots each subsequent correction pass independently with parent-child
    lineage, and records correction authorization and unresolved deficiencies.
    """

    def __init__(self, history_store: AppendOnlyHistoryStore, max_iterations: int = 2):
        self.history_store = history_store
        self.max_iterations = max_iterations

    def run(
        self,
        input_files: list[Path],
        artifact_files_fn: Callable[[], list[Path]],
        validator_fn: Callable[[], dict[str, Any]],
        repair_fn: Callable[[dict[str, Any], int], dict[str, Any]],
        authorized_by: str = "POLICY_BOUNDED_DETERMINISTIC_REPAIR",
        authorization_basis: str = "BoundedCorrectionLoop max_iterations policy",
        applicable_requirements: list[str] | None = None,
    ) -> dict[str, Any]:
        input_snaps = [
            self.history_store.snapshot_file(p, pass_number=0, role="input")
            for p in input_files
            if p.exists()
        ]

        pass0_files = [p for p in artifact_files_fn() if p.exists()]
        latest_snap_by_name: dict[str, SnapshotRecord] = {}
        pass0_snaps: list[SnapshotRecord] = []
        for p in pass0_files:
            snap = self.history_store.snapshot_file(p, pass_number=0, role="generated_artifact")
            pass0_snaps.append(snap)
            latest_snap_by_name[snap.logical_name] = snap

        val_report = validator_fn()
        self.history_store.record_pass(
            pass_number=0,
            phase="initial_validation",
            artifact_snapshots=pass0_snaps,
            validation_results=val_report,
        )

        iteration = 0
        while val_report.get("overall_status") not in ("COMPLETE", "PASS") and iteration < self.max_iterations:
            iteration += 1
            motivating_failures = list(val_report.get("failures", []))
            repair_log = repair_fn(val_report, iteration)

            curr_files = [p for p in artifact_files_fn() if p.exists()]
            curr_snaps: list[SnapshotRecord] = []
            for p in curr_files:
                parent_id = latest_snap_by_name[p.name].snapshot_id if p.name in latest_snap_by_name else None
                snap = self.history_store.snapshot_file(
                    p,
                    pass_number=iteration,
                    role="corrected_artifact",
                    parent_snapshot_id=parent_id,
                )
                curr_snaps.append(snap)
                latest_snap_by_name[snap.logical_name] = snap

            val_report = validator_fn()
            corr = CorrectionRecord(
                correction_id=f"CORR-{self.history_store.execution_id}-P{iteration:02d}",
                pass_number=iteration,
                motivating_validation_id=f"VAL-P{iteration-1:02d}",
                motivating_failures=motivating_failures,
                applicable_requirements=list(applicable_requirements or []),
                authorized_by=authorized_by,
                authorization_basis=authorization_basis,
                proposed_actions=list(repair_log.get("actions", [str(repair_log)])),
                parent_pass=iteration - 1,
                created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            self.history_store.record_pass(
                pass_number=iteration,
                phase="bounded_correction_revalidation",
                artifact_snapshots=curr_snaps,
                validation_results=val_report,
                correction=corr,
            )

        unresolved = [] if val_report.get("overall_status") in ("COMPLETE", "PASS") else list(val_report.get("failures", []))
        self.history_store.record_final_disposition(
            final_status=val_report.get("overall_status", "UNKNOWN"),
            unresolved_deficiencies=unresolved,
        )
        return {
            "execution_id": self.history_store.execution_id,
            "final_status": val_report.get("overall_status", "UNKNOWN"),
            "iterations_executed": iteration,
            "max_iterations": self.max_iterations,
            "input_snapshots": [s.to_dict() for s in input_snaps],
            "pass0_snapshots": [s.to_dict() for s in pass0_snaps],
            "unresolved_deficiencies": unresolved,
            "manifest": self.history_store.get_manifest(),
        }
