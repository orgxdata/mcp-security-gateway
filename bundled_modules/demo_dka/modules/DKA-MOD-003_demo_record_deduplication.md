---
{
  "permanent_id": "DKA-MOD-003",
  "placement_code": "DEMO.DKA.03",
  "title": "Identity-Safe Duplicate Detection (Demo)",
  "version": "1.0.0",
  "ois_operations": [
    "REVIEW",
    "RESEARCH",
    "TEST"
  ],
  "authority_tier": 2,
  "modes": [
    "data_engineering",
    "entity_reconciliation"
  ],
  "mediums": [
    "tabular_dataset"
  ],
  "activation_concepts": [
    "deduplication",
    "reconciliation",
    "duplicate detection",
    "conflict preservation"
  ],
  "depends_on": [
    "source-provenance"
  ],
  "co_activates": [],
  "conflicts_with": [],
  "taxonomy_capability_ids": [
    "DEMO-CAP-003"
  ],
  "required_inputs": [
    "Registered dataset ID",
    "Key columns"
  ],
  "required_outputs": [
    "conflict_report.csv"
  ],
  "validator_refs": [
    "DKA-VAL-08-EXACT-DUP"
  ],
  "source_bindings": [
    {
      "source_id": "DEMO-DKA-SRC-003",
      "citation": "Synthetic Open-Source Demo Reference",
      "core_claim": "Preserving every conflicting row prevents silent last-write-wins data corruption.",
      "distortion_guardrail": "Never auto-merge ambiguous duplicate records without review.",
      "evidence_basis": "OBSERVED"
    }
  ]
}
---
# DKA-MOD-003 — Identity-Safe Duplicate Detection (Synthetic Demo)

## Overview
Generic synthetic demonstration module paired with `DKA-VAL-08-EXACT-DUP` and `context_efficiency.py` identity-safe external dataset offloading.

## Procedure
1. Classify each record identifier as `UNIQUE`, `EXACT_DUPLICATE`, or `CONFLICTING_OBSERVATIONS`.
2. Retain row numbers and content hashes for every observation.
3. Surface conflicts via paginated MCP tool calls (`get_data_exceptions`, `get_record_details`).
