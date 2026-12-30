---
{
  "permanent_id": "CKA-0810",
  "placement_code": "DEMO.01.02",
  "taxonomy_status": "Demo_Synthetic",
  "title": "Accessible Color Contrast Guidelines (Demo)",
  "version": "1.0.0",
  "ois_operations": [
    "CREATE",
    "UPDATE",
    "REVIEW",
    "TEST"
  ],
  "authority_tier": 2,
  "creative_modes": [
    "functional",
    "commercial",
    "specification_driven"
  ],
  "mediums": [
    "markdown_spec",
    "web_ui"
  ],
  "activation_concepts": [
    "accessibility",
    "wcag",
    "contrast",
    "color_palette"
  ],
  "depends_on": [
    "source-provenance"
  ],
  "co_activates": [],
  "conflicts_with": [],
  "capabilities": [
    "demo_wcag_contrast_verification"
  ],
  "evidence_register": "documented",
  "programmatic_checks": [
    "wcag_contrast_aa"
  ],
  "source_bindings": [
    {
      "source_id": "DEMO-SRC-002",
      "citation": "W3C WCAG 2.2 Contrast (Minimum) 1.4.3 (https://www.w3.org/TR/WCAG22/)",
      "core_claim": "Normal text requires a luminance contrast ratio of at least 4.5:1.",
      "distortion_guardrail": "Compute exact relative luminance ratios deterministically.",
      "evidence_basis": "OBSERVED"
    }
  ]
}
---
# CKA-0810 — Accessible Color Contrast Guidelines (Synthetic Demo)

## Overview
Generic synthetic demonstration module paired with the built-in `CKA-VAL-WCAG` deterministic contrast validator.

## Checklist
1. Declare foreground/background hex color pairs explicitly.
2. Confirm every normal-text pair achieves at least 4.5:1 WCAG AA contrast.
3. Flag any failing color pairings before marking a deliverable complete.
