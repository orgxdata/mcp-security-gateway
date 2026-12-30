---
{
  "permanent_id": "CKA-0841",
  "placement_code": "DEMO.01.03",
  "taxonomy_status": "Demo_Synthetic",
  "title": "Evidence Grounding and Citation Hygiene (Demo)",
  "version": "1.0.0",
  "ois_operations": [
    "RESEARCH",
    "REVIEW",
    "CREATE"
  ],
  "authority_tier": 2,
  "creative_modes": [
    "functional",
    "specification_driven"
  ],
  "mediums": [
    "markdown_spec",
    "general"
  ],
  "activation_concepts": [
    "research",
    "evidence",
    "citations",
    "verification"
  ],
  "depends_on": [
    "source-provenance"
  ],
  "co_activates": [],
  "conflicts_with": [],
  "capabilities": [
    "demo_evidence_summary"
  ],
  "evidence_register": "documented | interpreted",
  "programmatic_checks": [],
  "source_bindings": [
    {
      "source_id": "DEMO-SRC-003",
      "citation": "Synthetic Open-Source Demo Reference",
      "core_claim": "Separate observed measurements from inferred conclusions in engineering reports.",
      "distortion_guardrail": "Never fabricate citations or unverified test outputs.",
      "evidence_basis": "OBSERVED"
    }
  ]
}
---
# CKA-0841 — Evidence Grounding and Citation Hygiene (Synthetic Demo)

## Overview
Generic synthetic demonstration module illustrating structured provenance metadata and explicit separation between observed evidence and interpreted findings.

## Checklist
1. Label observed outputs separately from inferred recommendations.
2. Preserve source hashes or identifiers when summarizing external inputs.
3. Escalate unverified claims for human review.
