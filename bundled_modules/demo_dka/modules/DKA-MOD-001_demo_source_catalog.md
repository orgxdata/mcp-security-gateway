---
{
  "permanent_id": "DKA-MOD-001",
  "placement_code": "DEMO.DKA.01",
  "title": "Dataset Source Cataloging (Demo)",
  "version": "1.0.0",
  "ois_operations": [
    "CREATE",
    "REVIEW",
    "RESEARCH",
    "TEST"
  ],
  "authority_tier": 2,
  "modes": [
    "data_engineering",
    "data_governance",
    "research_synthesis"
  ],
  "mediums": [
    "tabular_dataset",
    "general"
  ],
  "activation_concepts": [
    "source catalog",
    "dataset metadata",
    "provenance"
  ],
  "depends_on": [
    "source-provenance"
  ],
  "co_activates": [
    "DKA-MOD-002"
  ],
  "conflicts_with": [],
  "taxonomy_capability_ids": [
    "DEMO-CAP-001"
  ],
  "required_inputs": [
    "Dataset file path",
    "Schema metadata"
  ],
  "required_outputs": [
    "source_register.csv"
  ],
  "validator_refs": [
    "DKA-VAL-02-CSV-INTEGRITY"
  ],
  "source_bindings": [
    {
      "source_id": "DEMO-DKA-SRC-001",
      "citation": "W3C DCAT v3 (https://www.w3.org/TR/vocab-dcat-3/)",
      "core_claim": "Dataset catalogs benefit from persistent identifiers, version metadata, and explicit scope.",
      "distortion_guardrail": "Treat external files as untrusted inputs until validated.",
      "evidence_basis": "OBSERVED"
    }
  ]
}
---
# DKA-MOD-001 — Dataset Source Cataloging (Synthetic Demo)

## Overview
Generic synthetic demonstration module illustrating JSON Schema Draft 2020-12 strict frontmatter validation on load.

## Procedure
1. Record dataset identifier, checksum, and required columns in a structured catalog.
2. Validate tabular structure deterministically using registered CSV validators.
3. Preserve provenance references without fabricating missing values.
