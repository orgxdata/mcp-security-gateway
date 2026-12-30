---
{
  "permanent_id": "CKA-P001",
  "placement_code": "DEMO.01.04",
  "taxonomy_status": "Demo_Synthetic",
  "title": "Structured Specification Template (Demo)",
  "version": "1.0.0",
  "ois_operations": [
    "CREATE",
    "UPDATE",
    "REVIEW"
  ],
  "authority_tier": 2,
  "creative_modes": [
    "commercial",
    "functional",
    "specification_driven"
  ],
  "mediums": [
    "markdown_spec",
    "general"
  ],
  "activation_concepts": [
    "specification",
    "brand",
    "template",
    "deliverable"
  ],
  "depends_on": [
    "source-provenance"
  ],
  "co_activates": [
    "CKA-0241"
  ],
  "conflicts_with": [],
  "capabilities": [
    "demo_specification_authoring"
  ],
  "evidence_register": "documented",
  "programmatic_checks": [
    "has_section:Color Palette"
  ],
  "source_bindings": [
    {
      "source_id": "DEMO-SRC-004",
      "citation": "Synthetic Open-Source Demo Reference",
      "core_claim": "Explicit deliverable contracts enable deterministic schema and structural verification.",
      "distortion_guardrail": "Validate all required sections programmatically.",
      "evidence_basis": "OBSERVED"
    }
  ]
}
---
# CKA-P001 — Structured Specification Template (Synthetic Demo)

## Overview
Generic synthetic demonstration module exercised by `describe_capability` and deliverable-contract tests in the public test suite.

## Checklist
1. Define clear objective, required sections, and acceptance checks.
2. Pair every required section with a deterministic validator where possible.
3. Record artifact hashes upon submission.
