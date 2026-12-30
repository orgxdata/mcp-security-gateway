"""
OIS Shared Execution Core v0.2 — Module Registry & Multi-Architecture Federation.
Addresses CORE-CHG-007 (full Draft 2020-12 JSON Schema validation during load)
and PLATFORM-035 Area 1 (multi-architecture namespace federation).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .validation_utils import validate_json_schema, validate_graph_acyclicity


OIS_BUILTIN_DEPENDENCIES = {
    "source-provenance",
    "authorization-boundaries",
    "artifact-stewardship",
    "research-evidence",
    "data-integrity",
}

CORE_MODULE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "permanent_id",
        "placement_code",
        "title",
        "version",
        "ois_operations",
        "authority_tier",
        "depends_on",
        "co_activates",
        "conflicts_with",
    ],
    "properties": {
        "permanent_id": {"type": "string", "minLength": 3},
        "placement_code": {"type": "string", "minLength": 2},
        "title": {"type": "string", "minLength": 2},
        "version": {"type": "string", "minLength": 1},
        "ois_operations": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "authority_tier": {"type": "integer", "minimum": 1, "maximum": 5},
        "depends_on": {"type": "array", "items": {"type": "string"}},
        "co_activates": {"type": "array", "items": {"type": "string"}},
        "conflicts_with": {"type": "array", "items": {"type": "string"}},
        "descriptive_links": {"type": "array", "items": {"type": "string"}},
        "intellectual_disagreements": {"type": "array", "items": {"type": "object"}},
        "activation_concepts": {"type": "array", "items": {"type": "string"}},
        "required_validators": {"type": "array", "items": {"type": "string"}},
    },
    "additionalProperties": True,
}


@dataclass
class FunctionalArchitectureDescriptor:
    architecture_id: str        # e.g., "CKA" or "DKA"
    display_name: str
    module_id_prefix: str       # e.g., "CKA-" or "DKA-MOD-"
    mode_field_name: str = "modes"
    medium_field_name: str = "mediums"
    valid_modes: list[str] = field(default_factory=list)
    schema_path: Path | None = None
    modules_dir: Path | None = None
    version: str = "0.2.0"


class ModuleRegistry:
    """
    Loads, deeply validates (Draft 2020-12 JSON Schema), and indexes instruction
    modules for any Functional Architecture.
    """

    def __init__(self, descriptor: FunctionalArchitectureDescriptor):
        self.descriptor = descriptor
        self.modules: dict[str, dict[str, Any]] = {}
        self.errors: list[str] = []

    def load(
        self,
        modules_dir: Path | None = None,
        schema_path: Path | None = None,
        strict_schema: bool = True,
    ) -> tuple[dict[str, dict[str, Any]], list[str]]:
        mdir = modules_dir or self.descriptor.modules_dir
        spath = schema_path or self.descriptor.schema_path
        if mdir is None:
            raise ValueError("modules_dir must be provided either on descriptor or load().")

        arch_schema: dict[str, Any] | None = None
        if spath is not None and spath.exists():
            arch_schema = json.loads(spath.read_text(encoding="utf-8"))

        prefix = self.descriptor.module_id_prefix
        self.modules = {}
        self.errors = []

        for p in sorted(mdir.glob(f"{prefix}*.md")):
            raw = p.read_text(encoding="utf-8")
            m = re.match(r"^---\n(\{.*?\})\n---\n(.*)$", raw, re.S)
            if not m:
                self.errors.append(f"MALFORMED_FRONTMATTER: {p.name}")
                continue
            try:
                meta = json.loads(m.group(1))
            except json.JSONDecodeError as e:
                self.errors.append(f"INVALID_JSON_FRONTMATTER: {p.name} ({e})")
                continue

            # 1. Core schema validation (Draft 2020-12)
            core_chk = validate_json_schema(meta, CORE_MODULE_SCHEMA)
            if not core_chk["valid"]:
                for f in core_chk["failures"]:
                    self.errors.append(f"CORE_SCHEMA_VIOLATION ({p.name}): {f}")
                continue

            # 2. Architecture-specific deep JSON Schema validation (CORE-CHG-007)
            if arch_schema is not None and strict_schema:
                arch_chk = validate_json_schema(meta, arch_schema)
                if not arch_chk["valid"]:
                    for f in arch_chk["failures"]:
                        self.errors.append(f"ARCH_SCHEMA_VIOLATION ({p.name}): {f}")
                    continue

            pid = meta["permanent_id"]
            if pid in self.modules:
                self.errors.append(f"DUPLICATE_MODULE_ID: {pid} in {p.name} and {self.modules[pid]['_file']}")
                continue

            mode_key = self.descriptor.mode_field_name
            medium_key = self.descriptor.medium_field_name
            meta["_modes"] = list(meta.get(mode_key, meta.get("modes", [])))
            meta["_mediums"] = list(meta.get(medium_key, meta.get("mediums", [])))
            meta["_body"] = m.group(2).strip()
            meta["_file"] = p.name
            meta["_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
            meta["_architecture_id"] = self.descriptor.architecture_id
            meta["_byte_size"] = len(raw.encode("utf-8"))
            self.modules[pid] = meta

        # Validate dependencies (executable depends_on only; descriptive_links are never treated as executable!)
        edges: list[tuple[str, str]] = []
        for pid, mod in self.modules.items():
            for dep in mod.get("depends_on", []):
                if dep.startswith(prefix):
                    if dep not in self.modules:
                        self.errors.append(f"UNKNOWN_DEPENDENCY: {pid} depends on missing module {dep}")
                    else:
                        edges.append((pid, dep))
                elif dep not in OIS_BUILTIN_DEPENDENCIES:
                    # Cross-architecture dep allowed if formatted as ARCH:MOD or checked in federation
                    if ":" not in dep:
                        self.errors.append(f"UNKNOWN_OIS_DEPENDENCY: {pid} depends on unrecognized policy {dep}")

        if edges:
            dag = validate_graph_acyclicity(edges)
            if not dag["valid"]:
                for f in dag["failures"]:
                    self.errors.append(f"DEPENDENCY_CYCLE: {f}")

        return self.modules, self.errors


class MultiArchitectureRegistry:
    """
    Federates multiple FunctionalArchitectureDescriptors (e.g., CKA + DKA)
    while preserving architecture namespaces, compact discovery summaries,
    and cross-architecture collision checks.
    """

    def __init__(self) -> None:
        self.descriptors: dict[str, FunctionalArchitectureDescriptor] = {}
        self.modules: dict[str, dict[str, Any]] = {}
        self.modules_by_arch: dict[str, dict[str, dict[str, Any]]] = {}
        self.errors: list[str] = []

    def register_architecture(
        self,
        descriptor: FunctionalArchitectureDescriptor,
        modules: dict[str, dict[str, Any]] | None = None,
        strict_schema: bool = True,
    ) -> list[str]:
        arch_id = descriptor.architecture_id
        if arch_id in self.descriptors:
            err = f"DUPLICATE_ARCHITECTURE_ID: '{arch_id}' is already registered."
            self.errors.append(err)
            return [err]

        arch_errors: list[str] = []
        if modules is None:
            reg = ModuleRegistry(descriptor)
            loaded, arch_errors = reg.load(strict_schema=strict_schema)
        else:
            loaded = dict(modules)

        for pid, mod in loaded.items():
            if pid in self.modules:
                arch_errors.append(
                    f"CROSS_ARCH_ID_COLLISION: module '{pid}' in '{arch_id}' collides with '{self.modules[pid]['_architecture_id']}'"
                )
                continue
            mod_copy = dict(mod)
            mod_copy.setdefault("_architecture_id", arch_id)
            mod_copy.setdefault("_modes", list(mod_copy.get(descriptor.mode_field_name, mod_copy.get("modes", []))))
            mod_copy.setdefault("_mediums", list(mod_copy.get(descriptor.medium_field_name, mod_copy.get("mediums", []))))
            self.modules[pid] = mod_copy

        self.descriptors[arch_id] = descriptor
        self.modules_by_arch[arch_id] = {pid: self.modules[pid] for pid in loaded if pid in self.modules}
        self.errors.extend(arch_errors)
        return arch_errors

    def compact_catalog(self) -> list[dict[str, Any]]:
        """Return token-efficient capability discovery summaries (no full module bodies)."""
        out = []
        for pid in sorted(self.modules):
            m = self.modules[pid]
            out.append({
                "permanent_id": pid,
                "architecture_id": m["_architecture_id"],
                "title": m["title"],
                "authority_tier": m["authority_tier"],
                "modes": m.get("_modes", []),
                "activation_concepts": m.get("activation_concepts", [])[:8],
                "depends_on": m.get("depends_on", []),
            })
        return out
