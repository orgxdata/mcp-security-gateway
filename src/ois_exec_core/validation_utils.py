"""
OIS Shared Execution Core v0.2 — Reusable Computational Validation Utilities.
Addresses CORE-CHG-002 and CORE-CHG-007.

Explicitly separates generic computational primitives (JSON Schema Draft 2020-12,
CSV integrity, referential integrity, DAG/tree cycle detection, artifact manifests,
file hashes, controlled values) from domain-specific CKA/DKA professional validators.

Dependencies:
  - Python 3.11+ standard library (csv, graphlib, hashlib, json, pathlib, re)
  - jsonschema >= 4.18 (MIT License) for Draft 2020-12 JSON Schema validation
  - PyYAML >= 6.0 (MIT License) optional for YAML config validation
"""

from __future__ import annotations

import csv
import graphlib
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


# ---------------------------------------------------------------------------
# 1. JSON Schema Draft 2020-12 & Structured Configuration Validation
# ---------------------------------------------------------------------------

def validate_json_schema(instance: Any, schema: dict[str, Any]) -> dict[str, Any]:
    """Validate any Python object against a JSON Schema Draft 2020-12 schema."""
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        return {
            "valid": False,
            "schema_error": True,
            "failures": [f"INVALID_JSON_SCHEMA: {exc}"],
        }
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    failures = []
    for err in errors:
        loc = ".".join(str(p) for p in err.absolute_path) or "<root>"
        failures.append(f"{loc}: {err.message}")
    return {
        "valid": len(failures) == 0,
        "schema_error": False,
        "error_count": len(failures),
        "failures": failures,
    }


def validate_structured_config(config_path: Path, schema: dict[str, Any]) -> dict[str, Any]:
    """Load JSON or YAML configuration file and validate against Draft 2020-12 schema."""
    if not config_path.exists():
        return {"valid": False, "parseable": False, "failures": [f"Missing config file: {config_path}"]}
    raw = config_path.read_text(encoding="utf-8")
    try:
        if config_path.suffix.lower() in (".yaml", ".yml"):
            if yaml is None:
                return {"valid": False, "parseable": False, "failures": ["PyYAML not installed for YAML parsing"]}
            data = yaml.safe_load(raw)
        else:
            data = json.loads(raw)
    except Exception as exc:
        return {"valid": False, "parseable": False, "failures": [f"Config parse error in {config_path.name}: {exc}"]}
    res = validate_json_schema(data, schema)
    res["parseable"] = True
    res["file"] = config_path.name
    return res


# ---------------------------------------------------------------------------
# 2. Required Properties & Controlled Values
# ---------------------------------------------------------------------------

def validate_required_properties(obj: dict[str, Any], required_keys: list[str]) -> dict[str, Any]:
    missing = [k for k in required_keys if k not in obj or obj[k] is None or obj[k] == ""]
    return {
        "valid": len(missing) == 0,
        "missing_properties": missing,
        "failures": [f"Missing or empty required property: '{k}'" for k in missing],
    }


def validate_controlled_values(
    rows: list[dict[str, Any]],
    column: str,
    allowed_values: set[str] | list[str],
    allow_empty: bool = False,
) -> dict[str, Any]:
    allowed = set(allowed_values)
    violations: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=2):
        val = (row.get(column) or "").strip() if isinstance(row.get(column), str) else row.get(column)
        if (val is None or val == "") and allow_empty:
            continue
        if val not in allowed:
            violations.append({"row": idx, "column": column, "value": val})
    return {
        "valid": len(violations) == 0,
        "column": column,
        "violation_count": len(violations),
        "violations": violations[:25],
        "failures": [f"Row {v['row']} column '{column}' has disallowed value {v['value']!r}" for v in violations[:10]],
    }


# ---------------------------------------------------------------------------
# 3. CSV Integrity & Identifier Consistency
# ---------------------------------------------------------------------------

def _check_scalar_type(value: str, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        try:
            int(value)
            return True
        except ValueError:
            return False
    if expected_type == "number":
        try:
            float(value)
            return True
        except ValueError:
            return False
    if expected_type == "boolean":
        return value.lower() in ("true", "false", "1", "0", "yes", "no")
    if expected_type == "iso_date":
        return bool(re.match(r"^\d{4}-\d{2}-\d{2}$", value))
    return True


def validate_csv_integrity(
    csv_path: Path,
    required_columns: list[str],
    primary_key: str | None = None,
    min_rows: int = 1,
    non_empty_columns: list[str] | None = None,
    type_rules: dict[str, str] | None = None,
    controlled_values: dict[str, list[str]] | None = None,
    id_pattern: str | None = None,
) -> dict[str, Any]:
    """Comprehensive deterministic CSV structural, type, PK, and controlled-value validator."""
    if not csv_path.exists():
        return {"parseable": False, "valid": False, "row_count": 0, "failures": [f"Missing CSV file: {csv_path.name}"]}
    try:
        with open(csv_path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            headers = reader.fieldnames or []
            rows = list(reader)
    except Exception as exc:
        return {"parseable": False, "valid": False, "row_count": 0, "failures": [f"CSV parse error in {csv_path.name}: {exc}"]}

    failures: list[str] = []
    missing_cols = [c for c in required_columns if c not in headers]
    if missing_cols:
        failures.append(f"{csv_path.name}: missing required columns {missing_cols}")
    if len(rows) < min_rows:
        failures.append(f"{csv_path.name}: row count {len(rows)} < min_rows {min_rows}")

    duplicate_keys: list[str] = []
    malformed_ids: list[str] = []
    if primary_key and primary_key in headers:
        seen: set[str] = set()
        rx = re.compile(id_pattern) if id_pattern else None
        for idx, r in enumerate(rows, start=2):
            val = (r.get(primary_key) or "").strip()
            if not val:
                failures.append(f"{csv_path.name} row {idx}: empty primary key '{primary_key}'")
                continue
            if rx and not rx.match(val):
                malformed_ids.append(f"row {idx}:{val}")
            if val in seen:
                duplicate_keys.append(val)
            else:
                seen.add(val)
        if duplicate_keys:
            failures.append(f"{csv_path.name}: duplicate primary keys in '{primary_key}': {sorted(set(duplicate_keys))[:10]}")
        if malformed_ids:
            failures.append(f"{csv_path.name}: primary keys failing pattern '{id_pattern}': {malformed_ids[:10]}")

    empty_cells: list[str] = []
    for col in (non_empty_columns if non_empty_columns is not None else required_columns):
        if col not in headers:
            continue
        for idx, r in enumerate(rows, start=2):
            if not (r.get(col) or "").strip():
                empty_cells.append(f"row {idx}:{col}")
    if empty_cells:
        failures.append(f"{csv_path.name}: empty required cells ({len(empty_cells)}): {empty_cells[:5]}")

    type_errors: list[str] = []
    for col, expected_t in (type_rules or {}).items():
        if col not in headers:
            continue
        for idx, r in enumerate(rows, start=2):
            val = (r.get(col) or "").strip()
            if val and not _check_scalar_type(val, expected_t):
                type_errors.append(f"row {idx}:{col}={val!r} (expected {expected_t})")
    if type_errors:
        failures.append(f"{csv_path.name}: type violations ({len(type_errors)}): {type_errors[:5]}")

    cv_errors: list[str] = []
    for col, allowed in (controlled_values or {}).items():
        if col not in headers:
            continue
        cv_res = validate_controlled_values(rows, col, allowed)
        if not cv_res["valid"]:
            cv_errors.extend(cv_res["failures"])
    if cv_errors:
        failures.extend(cv_errors[:5])

    return {
        "parseable": True,
        "valid": len(failures) == 0,
        "headers": headers,
        "row_count": len(rows),
        "missing_columns": missing_cols,
        "duplicate_keys": sorted(set(duplicate_keys)),
        "malformed_ids": malformed_ids,
        "empty_cells_count": len(empty_cells),
        "type_errors": type_errors[:10],
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# 4. Referential Integrity & Cross-File Consistency
# ---------------------------------------------------------------------------

def validate_referential_integrity(
    child_rows: list[dict[str, Any]],
    parent_rows: list[dict[str, Any]],
    fk_column: str,
    pk_column: str,
    allow_null: bool = False,
    child_label: str = "child",
    parent_label: str = "parent",
) -> dict[str, Any]:
    parent_keys = {
        (r.get(pk_column) or "").strip()
        for r in parent_rows
        if (r.get(pk_column) or "").strip()
    }
    orphans: list[dict[str, Any]] = []
    null_fks: list[int] = []
    for idx, row in enumerate(child_rows, start=2):
        val = (row.get(fk_column) or "").strip()
        if not val:
            if not allow_null:
                null_fks.append(idx)
            continue
        if val not in parent_keys:
            orphans.append({"row": idx, "fk_column": fk_column, "value": val})
    failures: list[str] = []
    if null_fks:
        failures.append(f"{child_label}.{fk_column}: {len(null_fks)} null/empty foreign keys (rows {null_fks[:5]})")
    if orphans:
        sample = [f"row {o['row']}:{o['value']}" for o in orphans[:10]]
        failures.append(f"{child_label}.{fk_column} -> {parent_label}.{pk_column}: {len(orphans)} orphan references ({sample})")
    return {
        "valid": len(failures) == 0,
        "parent_key_count": len(parent_keys),
        "orphan_count": len(orphans),
        "orphans": orphans[:25],
        "null_fk_count": len(null_fks),
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# 5. Graph & Tree Acyclicity / Dependency Graph Validation (stdlib graphlib)
# ---------------------------------------------------------------------------

def validate_graph_acyclicity(edges: list[tuple[str, str]]) -> dict[str, Any]:
    """
    Validate directed edges (source -> target / node -> prerequisite) for DAG acyclicity.
    Uses Python stdlib graphlib.TopologicalSorter + deterministic DFS cycle witness.
    """
    adj: dict[str, list[str]] = {}
    nodes: set[str] = set()
    for src, dst in edges:
        nodes.add(src)
        nodes.add(dst)
        adj.setdefault(src, []).append(dst)
        adj.setdefault(dst, [])

    sorter = graphlib.TopologicalSorter({n: set(adj.get(n, [])) for n in sorted(nodes)})
    try:
        topo_order = list(sorter.static_order())
        return {
            "valid": True,
            "is_dag": True,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "topological_order": topo_order,
            "cycles": [],
            "failures": [],
        }
    except graphlib.CycleError as exc:
        cycle_nodes = list(exc.args[1]) if len(exc.args) > 1 else []
        cycle_str = " -> ".join(cycle_nodes) if cycle_nodes else str(exc)
        return {
            "valid": False,
            "is_dag": False,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "topological_order": [],
            "cycles": [cycle_nodes],
            "failures": [f"GRAPH_CYCLE_DETECTED: {cycle_str}"],
        }


def validate_tree_structure(parent_child_edges: list[tuple[str, str]], expected_root: str | None = None) -> dict[str, Any]:
    """Validate that (parent, child) edges form a valid rooted tree (acyclic, single parent per node, single root)."""
    dag = validate_graph_acyclicity(parent_child_edges)
    failures = list(dag["failures"])
    parents_of: dict[str, list[str]] = {}
    nodes: set[str] = set()
    for parent, child in parent_child_edges:
        nodes.add(parent)
        nodes.add(child)
        parents_of.setdefault(child, []).append(parent)
        parents_of.setdefault(parent, [])

    multi_parent = {n: ps for n, ps in parents_of.items() if len(ps) > 1}
    if multi_parent:
        failures.append(f"TREE_MULTI_PARENT: {multi_parent}")
    roots = sorted(n for n, ps in parents_of.items() if len(ps) == 0)
    if len(roots) != 1 and nodes:
        failures.append(f"TREE_INVALID_ROOT_COUNT: expected 1 root, found {len(roots)} ({roots})")
    if expected_root is not None and roots != [expected_root]:
        failures.append(f"TREE_UNEXPECTED_ROOT: expected '{expected_root}', found {roots}")

    return {
        "valid": len(failures) == 0,
        "is_tree": len(failures) == 0,
        "roots": roots,
        "multi_parent_nodes": multi_parent,
        "node_count": len(nodes),
        "edge_count": len(parent_child_edges),
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# 6. File Hashes & Artifact Manifest Verification
# ---------------------------------------------------------------------------

def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_file_hashes(expected_hashes: dict[str, str], base_dir: Path) -> dict[str, Any]:
    missing: list[str] = []
    mismatched: list[dict[str, str]] = []
    verified: list[str] = []
    for rel_path, expected in expected_hashes.items():
        fpath = base_dir / rel_path
        if not fpath.exists():
            missing.append(rel_path)
            continue
        actual = compute_sha256(fpath)
        if actual.lower() != expected.lower():
            mismatched.append({"file": rel_path, "expected": expected, "actual": actual})
        else:
            verified.append(rel_path)
    failures = [f"Missing file: {m}" for m in missing] + [
        f"Hash mismatch for {mm['file']}: expected {mm['expected'][:12]}..., got {mm['actual'][:12]}..."
        for mm in mismatched
    ]
    return {
        "valid": len(failures) == 0,
        "verified_count": len(verified),
        "missing": missing,
        "mismatched": mismatched,
        "failures": failures,
    }


def validate_artifact_manifest(manifest_path: Path, base_dir: Path) -> dict[str, Any]:
    if not manifest_path.exists():
        return {"valid": False, "failures": [f"Missing manifest: {manifest_path}"]}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"valid": False, "failures": [f"Invalid JSON manifest: {exc}"]}
    files_map = manifest.get("files") or manifest.get("hashes") or {}
    if not isinstance(files_map, dict):
        return {"valid": False, "failures": ["Manifest 'files'/'hashes' must be an object mapping path -> sha256"]}
    res = verify_file_hashes(files_map, base_dir)
    res["manifest_file"] = manifest_path.name
    return res


# ---------------------------------------------------------------------------
# 7. Backward-Compatible v0.1 Utilities (preserved for CKA/DKA compatibility)
# ---------------------------------------------------------------------------

def hex_to_rgb(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def rel_luminance(rgb: tuple[int, int, int]) -> float:
    def ch(c: int) -> float:
        s = c / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4
    r, g, b = rgb
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def contrast_ratio(hex1: str, hex2: str) -> float:
    l1 = rel_luminance(hex_to_rgb(hex1))
    l2 = rel_luminance(hex_to_rgb(hex2))
    hi, lo = max(l1, l2), min(l1, l2)
    return round((hi + 0.05) / (lo + 0.05), 2)


def validate_wcag_contrast(text: str, min_ratio: float = 4.5) -> dict[str, Any]:
    hex_codes = sorted(set(h.upper() for h in re.findall(r"#[0-9A-Fa-f]{6}\b", text)))
    pairings = re.findall(r"(#[0-9A-Fa-f]{6})\s+on\s+(#[0-9A-Fa-f]{6})", text, re.I)
    checks = []
    failures = []
    for fg, bg in pairings:
        cr = contrast_ratio(fg, bg)
        passed = cr >= min_ratio
        checks.append({
            "pair": f"{fg.upper()} on {bg.upper()}",
            "ratio": cr,
            "wcag_aa_pass": cr >= 4.5,
            "wcag_aaa_pass": cr >= 7.0,
        })
        if not passed:
            failures.append(f"Contrast fail: {fg.upper()} on {bg.upper()} = {cr}:1 (< {min_ratio}:1)")
    return {
        "hex_codes_found": hex_codes,
        "hex_count": len(hex_codes),
        "declared_pairings_tested": len(checks),
        "all_pass": len(checks) > 0 and len(failures) == 0,
        "valid": len(checks) > 0 and len(failures) == 0,
        "pairings": checks,
        "failures": failures,
    }


def validate_csv_table(
    csv_path: Path,
    required_columns: list[str],
    primary_key: str | None = None,
    min_rows: int = 1,
    non_empty_columns: list[str] | None = None,
    foreign_key_refs: dict[str, set[str]] | None = None,
) -> dict[str, Any]:
    res = validate_csv_integrity(
        csv_path=csv_path,
        required_columns=required_columns,
        primary_key=primary_key,
        min_rows=min_rows,
        non_empty_columns=non_empty_columns,
    )
    orphan_fks: list[str] = []
    if res["parseable"] and foreign_key_refs:
        with open(csv_path, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        for fk_col, valid_set in foreign_key_refs.items():
            if fk_col not in res["headers"]:
                continue
            for idx, r in enumerate(rows, start=2):
                val = (r.get(fk_col) or "").strip()
                if val and val not in valid_set:
                    orphan_fks.append(f"row {idx}:{fk_col}={val}")
        if orphan_fks:
            res["failures"].append(f"{csv_path.name}: orphan foreign keys ({len(orphan_fks)}): {orphan_fks[:5]}")
            res["valid"] = False
    res["orphan_foreign_keys"] = orphan_fks
    return res


def validate_markdown_structure_and_substance(
    text: str,
    required_sections: list[tuple[str, str]],
    banned_terms: list[str] | None = None,
    min_words: int = 150,
    require_headings: bool = True,
) -> dict[str, Any]:
    low = text.lower()
    headings = re.findall(r"^#{1,4}\s+(.+)$", text, re.M)
    found_sections = [name for name, pat in required_sections if re.search(pat, low)]
    missing_sections = [name for name, pat in required_sections if not re.search(pat, low)]
    banned_hits = [term for term in (banned_terms or []) if term.lower() in low]
    word_count = len(text.split())

    struct_failures = []
    if require_headings and len(headings) < 2:
        struct_failures.append(f"Expected >=2 Markdown headings, found {len(headings)}")
    for ms in missing_sections:
        struct_failures.append(f"Missing required section/topic: {ms}")

    subst_failures = []
    if word_count < min_words:
        subst_failures.append(f"Word count {word_count} below substantive floor {min_words}")

    spec_failures = [f"Banned term/cliché found: '{b}'" for b in banned_hits]

    return {
        "heading_count": len(headings),
        "found_sections": found_sections,
        "missing_sections": missing_sections,
        "word_count": word_count,
        "banned_hits": banned_hits,
        "structural_failures": struct_failures,
        "substantive_failures": subst_failures,
        "specification_failures": spec_failures,
        "valid": (len(struct_failures) + len(subst_failures) + len(spec_failures)) == 0,
    }


def validate_source_and_evidence_integrity(
    text: str,
    expected_source_markers: list[str] | None = None,
    min_evidence_tags: int = 0,
    require_limitations: bool = False,
) -> dict[str, Any]:
    low = text.lower()
    ev_tags = re.findall(r"\b(?:OBSERVED|HUMAN-REPORTED|SYSTEM-ASSESSMENT|DESIGN-HYPOTHESIS)\b", text)
    has_limitations = bool(re.search(r"limitation|unverified|assumption|field verification|scope boundar", low))
    matched_markers = [m for m in (expected_source_markers or []) if m.lower() in low]
    missing_markers = [m for m in (expected_source_markers or []) if m.lower() not in low]

    failures = []
    if len(ev_tags) < min_evidence_tags:
        failures.append(f"OIS evidence-basis tags: found {len(ev_tags)}, required >= {min_evidence_tags}")
    if require_limitations and not has_limitations:
        failures.append("Missing explicit limitations / unverified-assumptions disclosure")
    if expected_source_markers and len(matched_markers) == 0:
        failures.append(f"No expected source markers referenced from {expected_source_markers}")

    return {
        "evidence_tag_count": len(ev_tags),
        "has_limitations_disclosure": has_limitations,
        "matched_source_markers": matched_markers,
        "missing_source_markers": missing_markers,
        "valid": len(failures) == 0,
        "failures": failures,
    }
