---
{
  "permanent_id": "DKA-MOD-002",
  "placement_code": "DEMO.DKA.02",
  "title": "Tabular Schema Integrity Validation (Demo)",
  "version": "1.0.0",
  "ois_operations": [
    "CREATE",
    "UPDATE",
    "REVIEW",
    "TEST"
  ],
  "authority_tier": 2,
  "modes": [
    "architecture_design",
    "data_engineering"
  ],
  "mediums": [
    "tabular_dataset",
    "markdown_spec"
  ],
  "activation_concepts": [
    "schema",
    "csv validation",
    "primary key",
    "data integrity"
  ],
  "depends_on": [
    "source-provenance"
  ],
  "co_activates": [],
  "conflicts_with": [],
  "taxonomy_capability_ids": [
    "DEMO-CAP-002"
  ],
  "required_inputs": [
    "Tabular CSV file",
    "Required column specification"
  ],
  "required_outputs": [
    "validation_summary.json"
  ],
  "validator_refs": [
    "DKA-VAL-02-CSV-INTEGRITY"
  ],
  "source_bindings": [
    {
      "source_id": "DEMO-DKA-SRC-002",
      "citation": "JSON Schema Draft 2020-12 (https://json-schema.org/draft/2020-12/schema)",
      "core_claim": "Declarative schemas allow deterministic structural validation prior to downstream execution.",
      "distortion_guardrail": "Fail closed when required columns or primary keys are missing.",
      "evidence_basis": "OBSERVED"
    }
  ]
}
---
# DKA-MOD-002 — Tabular Schema Integrity Validation (Synthetic Demo)

## Overview
Generic synthetic demonstration module paired with `DKA-VAL-02-CSV-INTEGRITY` for validating CSV columns, primary keys, and controlled vocabularies.

## Procedure
1. Verify all required columns exist and meet minimum row counts.
2. Check primary key uniqueness and report exact failing row numbers.
3. Quarantine rows with missing required fields rather than silently dropping them.
