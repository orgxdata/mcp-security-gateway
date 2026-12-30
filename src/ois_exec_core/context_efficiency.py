"""
OIS Shared Execution Core v0.2.1 — Context Efficiency & Identity-Safe External Data Offloading.

Repairs the v0.2 duplicate-ID silent overwrite defect:
  - Preserves EVERY original observation with row number, SHA-256 content hash, and dataset provenance.
  - Detects duplicate record identifiers explicitly instead of overwriting `_rows_by_id[rid]`.
  - Distinguishes:
      * UNIQUE: identifier appears once
      * EXACT_DUPLICATE: identifier appears multiple times with identical attribute values
      * CONFLICTING_OBSERVATIONS: identifier appears multiple times with differing attribute values
  - Preserves row multiplicity across all lookups and summaries.
  - Never silently selects the last encountered record.
  - Supports bounded, paginated retrieval of exceptions, identity conflicts, and individual records
    with full provenance and explicit uncertainty markers.

HONEST MEASUREMENT DISCLOSURE:
  All token figures computed locally are explicit heuristic estimates
  (estimated_tokens = ceil(len(text) / 4)) and byte counts. They are NOT
  provider-reported token measurements. Provider-reported usage must be recorded
  separately when live provider telemetry is available.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
from pathlib import Path
from typing import Any


class ContextBudgetEstimator:
    """Estimates local payload sizes (bytes, chars, heuristic chars/4 tokens) across execution strategies."""

    @staticmethod
    def estimate_payload(payload: Any) -> dict[str, Any]:
        text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
        byte_len = len(text.encode("utf-8"))
        char_len = len(text)
        return {
            "bytes": byte_len,
            "chars": char_len,
            "estimated_tokens_chars_div_4": math.ceil(char_len / 4),
            "measurement_source": "LOCAL_HEURISTIC_ESTIMATE_NOT_PROVIDER_REPORTED",
        }

    @classmethod
    def compare_strategies(cls, baseline_payload: Any, optimized_payload: Any, label: str = "comparison") -> dict[str, Any]:
        base = cls.estimate_payload(baseline_payload)
        opt = cls.estimate_payload(optimized_payload)
        saved_bytes = base["bytes"] - opt["bytes"]
        pct = round((saved_bytes / base["bytes"]) * 100.0, 2) if base["bytes"] > 0 else 0.0
        return {
            "comparison_label": label,
            "baseline_naive": base,
            "optimized_selective_or_offloaded": opt,
            "bytes_reduced": saved_bytes,
            "estimated_payload_reduction_pct": pct,
            "provider_token_savings_claimed": False,
            "disclaimer": "Measures local serialized payload size only; does not represent measured AI provider token billing.",
        }


class ExternalDataOffloader:
    """
    Identity-safe external computational processor for tabular CSV datasets.
    Preserves every original observation, row multiplicity, and provenance while
    exposing bounded summaries, paginated exceptions, and bounded conflict-aware
    record retrieval.
    """

    def __init__(
        self,
        csv_path: Path,
        id_column: str,
        required_columns: list[str],
        dedup_column: str | None = None,
    ):
        self.csv_path = Path(csv_path)
        self.id_column = id_column
        self.required_columns = list(required_columns)
        self.dedup_column = dedup_column

        self._dataset_sha256: str = ""
        self._headers: list[str] = []
        self._observations: list[dict[str, Any]] = []
        self._observations_by_id: dict[str, list[dict[str, Any]]] = {}
        self._identity_analysis: dict[str, dict[str, Any]] = {}
        self._exceptions: list[dict[str, Any]] = []
        self._identity_conflicts: list[dict[str, Any]] = []
        self._exact_duplicate_ids: list[dict[str, Any]] = []
        self._dup_candidates: list[dict[str, Any]] = []
        self._processed: bool = False

    @staticmethod
    def _hash_record(record: dict[str, Any]) -> str:
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def _find_differing_fields(observations: list[dict[str, Any]]) -> list[str]:
        if len(observations) < 2:
            return []
        all_keys: set[str] = set()
        for obs in observations:
            all_keys.update(obs["record"].keys())
        differing: list[str] = []
        for k in sorted(all_keys):
            vals = {obs["record"].get(k) for obs in observations}
            if len(vals) > 1:
                differing.append(k)
        return differing

    def process_externally(self, max_exceptions: int = 10) -> dict[str, Any]:
        raw_bytes = self.csv_path.read_bytes()
        self._dataset_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        with open(self.csv_path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            headers = list(reader.fieldnames or [])
            rows = list(reader)

        self._headers = headers
        self._observations = []
        self._observations_by_id = {}
        self._identity_analysis = {}
        self._exceptions = []
        self._identity_conflicts = []
        self._exact_duplicate_ids = []
        self._dup_candidates = []

        missing_cols = [c for c in self.required_columns if c not in headers]
        dup_tracker: dict[str, list[dict[str, Any]]] = {}
        null_counts: dict[str, int] = {c: 0 for c in headers}
        missing_id_rows = 0

        for idx, r in enumerate(rows, start=2):
            raw_id = (r.get(self.id_column) or "").strip() if self.id_column in headers else ""
            synthetic_id_assigned = False
            if not raw_id:
                rid = f"__MISSING_ID_ROW_{idx}"
                synthetic_id_assigned = True
                missing_id_rows += 1
            else:
                rid = raw_id

            rec_copy = dict(r)
            rec_hash = self._hash_record(rec_copy)
            obs = {
                "row_number": idx,
                "record_id": rid,
                "synthetic_id_assigned": synthetic_id_assigned,
                "record_sha256": rec_hash,
                "dataset_file": self.csv_path.name,
                "dataset_sha256": self._dataset_sha256[:16],
                "record": rec_copy,
            }
            self._observations.append(obs)
            self._observations_by_id.setdefault(rid, []).append(obs)

            row_issues: list[str] = []
            for c in headers:
                if not (r.get(c) or "").strip():
                    null_counts[c] += 1
                    if c in self.required_columns:
                        row_issues.append(f"empty:{c}")
            if synthetic_id_assigned:
                row_issues.append(f"missing_identifier:{self.id_column}")

            if row_issues:
                self._exceptions.append({
                    "exception_type": "FIELD_OR_ID_DEFECT",
                    "row_number": idx,
                    "record_id": rid,
                    "issues": row_issues,
                    "record_sha256": rec_hash,
                })

            if self.dedup_column and self.dedup_column in headers:
                key = " ".join((r.get(self.dedup_column) or "").strip().upper().split())
                if key:
                    dup_tracker.setdefault(key, []).append({"record_id": rid, "row_number": idx})

        # Analyze record_id multiplicity: distinguish exact duplicates from conflicting observations
        for rid, obs_list in self._observations_by_id.items():
            if len(obs_list) == 1:
                self._identity_analysis[rid] = {
                    "record_id": rid,
                    "identity_status": "UNIQUE",
                    "observation_count": 1,
                    "row_numbers": [obs_list[0]["row_number"]],
                    "distinct_observation_hashes": [obs_list[0]["record_sha256"]],
                    "differing_fields": [],
                }
                continue

            distinct_hashes = list(dict.fromkeys(o["record_sha256"] for o in obs_list))
            row_nums = [o["row_number"] for o in obs_list]
            if len(distinct_hashes) == 1:
                entry = {
                    "record_id": rid,
                    "identity_status": "EXACT_DUPLICATE",
                    "observation_count": len(obs_list),
                    "row_numbers": row_nums,
                    "distinct_observation_hashes": distinct_hashes,
                    "differing_fields": [],
                }
                self._identity_analysis[rid] = entry
                self._exact_duplicate_ids.append(entry)
                self._exceptions.append({
                    "exception_type": "EXACT_DUPLICATE_IDENTIFIER",
                    "row_numbers": row_nums,
                    "record_id": rid,
                    "issues": [f"exact_duplicate_id:count={len(obs_list)}"],
                })
            else:
                diff_fields = self._find_differing_fields(obs_list)
                entry = {
                    "record_id": rid,
                    "identity_status": "CONFLICTING_OBSERVATIONS",
                    "observation_count": len(obs_list),
                    "row_numbers": row_nums,
                    "distinct_observation_hashes": distinct_hashes,
                    "differing_fields": diff_fields,
                    "uncertainty_note": (
                        f"Identifier '{rid}' has {len(obs_list)} observations with {len(distinct_hashes)} "
                        f"distinct attribute states across fields {diff_fields}; no record silently selected."
                    ),
                }
                self._identity_analysis[rid] = entry
                self._identity_conflicts.append(entry)
                self._exceptions.append({
                    "exception_type": "IDENTITY_CONFLICT",
                    "row_numbers": row_nums,
                    "record_id": rid,
                    "differing_fields": diff_fields,
                    "issues": [f"conflicting_observations:count={len(obs_list)}:fields={','.join(diff_fields)}"],
                })

        self._dup_candidates = [
            {
                "normalized_value": k,
                "record_ids": [item["record_id"] for item in items],
                "row_numbers": [item["row_number"] for item in items],
                "count": len(items),
            }
            for k, items in dup_tracker.items()
            if len(items) > 1
        ]
        self._processed = True

        return {
            "dataset_file": self.csv_path.name,
            "dataset_sha256": self._dataset_sha256,
            "id_column": self.id_column,
            "total_rows_processed_externally": len(rows),
            "unique_identifier_count": len(self._observations_by_id),
            "multiplicity_preserved": True,
            "headers": headers,
            "missing_required_columns": missing_cols,
            "missing_identifier_rows": missing_id_rows,
            "null_counts_by_column": null_counts,
            "exact_duplicate_id_count": len(self._exact_duplicate_ids),
            "identity_conflict_count": len(self._identity_conflicts),
            "has_identity_conflicts": len(self._identity_conflicts) > 0,
            "identity_conflict_sample": self._identity_conflicts[:max_exceptions],
            "exact_duplicate_id_sample": self._exact_duplicate_ids[:max_exceptions],
            "total_exception_rows": len(self._exceptions),
            "exception_sample": self._exceptions[:max_exceptions],
            "duplicate_candidate_group_count": len(self._dup_candidates),
            "duplicate_candidate_sample": self._dup_candidates[:max_exceptions],
            "record_lookup_available": True,
            "summary_limitations": (
                "Compact statistical summary with bounded samples; does not include all raw rows. "
                "Use paginated exception or record-detail retrieval to inspect specific observations."
            ),
        }

    def get_exceptions_page(
        self,
        offset: int = 0,
        limit: int = 10,
        exception_type: str | None = None,
    ) -> dict[str, Any]:
        """Bounded, paginated retrieval of dataset exceptions and identity conflicts."""
        if not self._processed:
            self.process_externally()
        offset = max(0, int(offset))
        limit = max(1, min(100, int(limit)))
        items = self._exceptions
        if exception_type:
            items = [e for e in items if e.get("exception_type") == exception_type]
        page = items[offset : offset + limit]
        return {
            "dataset_file": self.csv_path.name,
            "total_matching_exceptions": len(items),
            "offset": offset,
            "limit": limit,
            "returned_count": len(page),
            "has_more": (offset + limit) < len(items),
            "exceptions": page,
        }

    def fetch_records_by_id(
        self,
        record_ids: list[str],
        max_observations_per_id: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """
        Progressive, conflict-aware disclosure: retrieve ALL preserved observations for the
        requested record_ids (bounded by max_observations_per_id), preserving row multiplicity,
        provenance, and explicit conflict/uncertainty markers. Never silently returns only the last row.
        """
        if not self._processed:
            self.process_externally()
        max_obs = max(1, min(100, int(max_observations_per_id)))
        off = max(0, int(offset))

        results: list[dict[str, Any]] = []
        not_found: list[str] = []
        total_observations_returned = 0

        for rid in record_ids:
            obs_list = self._observations_by_id.get(rid)
            if not obs_list:
                not_found.append(rid)
                results.append({
                    "record_id": rid,
                    "identity_status": "NOT_FOUND",
                    "observation_count": 0,
                    "returned_count": 0,
                    "has_more_observations": False,
                    "differing_fields": [],
                    "observations": [],
                })
                continue

            analysis = self._identity_analysis[rid]
            sliced = obs_list[off : off + max_obs]
            total_observations_returned += len(sliced)
            entry: dict[str, Any] = {
                "record_id": rid,
                "identity_status": analysis["identity_status"],
                "observation_count": len(obs_list),
                "offset": off,
                "returned_count": len(sliced),
                "has_more_observations": (off + max_obs) < len(obs_list),
                "differing_fields": analysis["differing_fields"],
                "observations": sliced,
            }
            if analysis["identity_status"] == "CONFLICTING_OBSERVATIONS":
                entry["uncertainty_note"] = analysis["uncertainty_note"]
            elif analysis["identity_status"] == "EXACT_DUPLICATE":
                entry["multiplicity_note"] = (
                    f"Exact duplicate observed {len(obs_list)} times at rows {analysis['row_numbers']}; "
                    "row multiplicity preserved."
                )
            results.append(entry)

        return {
            "dataset_file": self.csv_path.name,
            "dataset_sha256": self._dataset_sha256,
            "requested_ids": list(record_ids),
            "found_id_count": len(record_ids) - len(not_found),
            "not_found_ids": not_found,
            "total_observations_returned": total_observations_returned,
            "multiplicity_preserved": True,
            "records": results,
        }
