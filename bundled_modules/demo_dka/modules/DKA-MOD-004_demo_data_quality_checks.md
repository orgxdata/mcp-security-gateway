---
{
  "permanent_id": "DKA-MOD-004",
  "placement_code": "DEMO.DKA.04",
  "title": "Bounded Data Quality Profiling (Demo)",
  "version": "1.0.0",
  "ois_operations": [
    "REVIEW",
    "RESEARCH",
    "TEST"
  ],
  "authority_tier": 2,
  "modes": [
    "data_engineering",
    "data_governance"
  ],
  "mediums": [
    "tabular_dataset",
    "general"
  ],
  "activation_concepts": [
    "data quality",
    "profiling",
    "pagination",
    "context efficiency"
  ],
  "depends_on": [
    "source-provenance"
  ],
  "co_activates": [],
  "conflicts_with": [],
  "taxonomy_capability_ids": [
    "DEMO-CAP-004"
  ],
  "required_inputs": [
    "Registered dataset ID"
  ],
  "required_outputs": [
    "quality_summary.json"
  ],
  "validator_refs": [
    "DKA-VAL-02-CSV-INTEGRITY"
  ],
  "source_bindings": [
    {
      "source_id": "DEMO-DKA-SRC-004",
      "citation": "Synthetic Open-Source Demo Reference",
      "core_claim": "Bounded summaries and paginated record lookups avoid overloading LLM context windows.",
      "distortion_guardrail": "Report byte counts and heuristic token estimates transparently.",
      "evidence_basis": "OBSERVED"
    }
  ]
}
---
# DKA-MOD-004 — Bounded Data Quality Profiling (Synthetic Demo)

## Overview
Generic synthetic demonstration module illustrating bounded summary profiling and paginated exception retrieval over large CSV fixtures (`DS-1500`).

## Procedure
1. Process registered datasets out-of-band on the server and return compact summary statistics.
2. Retrieve only bounded exception slices on demand.
3. Never expose raw host filesystem paths in tool responses or errors.
