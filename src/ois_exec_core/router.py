"""
OIS Shared Execution Core v0.2 — Pluggable Intake & Capability Routing Architecture.
Addresses CORE-CHG-003 and GAP-P2-003.

Supports:
  - Abstract IntakeRouter protocol
  - DeterministicRuleRouter (structured requests, explicit selection, keyword/deliverable rules)
  - BoundedLocalSemanticRouter (pure-Python TF-IDF cosine-similarity reference scorer;
    explicitly documents where external neural embedding / LLM semantic infrastructure is required)
  - HybridRouter (explicit selection + deterministic rules + semantic scoring,
    multi-capability & multi-architecture routing, uncertainty/clarification escalation)
  - Strict separation of executable_dependency vs descriptive_links (never activates a module
    merely because its topic is conceptually related)
  - Full auditable routing trace + human override / correction support
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
import math
import re
from typing import Any


@dataclass
class RoutingRequest:
    objective: str
    operation: str = "CREATE"
    requested_deliverables: list[str] = field(default_factory=list)
    explicit_capabilities: list[str] = field(default_factory=list)
    explicit_architectures: list[str] = field(default_factory=list)
    constraints: list[str] = field(default_factory=list)
    mode_hint: str | None = None
    medium_hint: str | None = None
    structured_tags: list[str] = field(default_factory=list)


@dataclass
class RoutingDecision:
    objective: str
    router_name: str
    status: str  # "ROUTED", "MULTI_ARCH_ROUTED", "UNCERTAIN_CLARIFICATION_REQUIRED", "NO_MATCH_ESCALATE"
    applicable_architectures: list[str]
    applicable_capabilities: list[str]
    required_knowledge: list[str]
    required_deliverables: list[str]
    relevant_methods: list[str]
    applicable_constraints: list[str]
    required_computational_operations: list[str]
    required_validators: list[str]
    inferred_mode: str
    inferred_medium: str
    confidence: float
    clarification_questions: list[str] = field(default_factory=list)
    suppressed_descriptive_neighbors: list[dict[str, str]] = field(default_factory=list)
    audit_trace: list[dict[str, Any]] = field(default_factory=list)
    semantic_infrastructure_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _tokenize(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9_]+", text.lower()) if len(t) > 1]


class IntakeRouter(ABC):
    """Abstract pluggable intake router protocol."""

    name: str = "abstract_router"

    @abstractmethod
    def route(
        self,
        request: RoutingRequest,
        modules: dict[str, dict[str, Any]],
    ) -> RoutingDecision:
        raise NotImplementedError


def _infer_medium(deliverables: list[str], hint: str | None) -> str:
    if hint:
        return hint
    dlvs = [d.lower() for d in deliverables]
    has_csv = any(d.endswith(".csv") for d in dlvs)
    has_json = any(d.endswith(".json") for d in dlvs)
    has_md = any(d.endswith(".md") for d in dlvs)
    if sum([has_csv, has_json, has_md]) >= 2:
        return "mixed_package"
    if has_csv:
        return "tabular_dataset"
    if has_json:
        return "json_schema"
    if has_md:
        return "markdown_spec"
    return "general"


def _collect_decision_facets(
    selected_ids: list[str],
    modules: dict[str, dict[str, Any]],
    request: RoutingRequest,
) -> dict[str, Any]:
    archs = sorted({modules[m]["_architecture_id"] for m in selected_ids if m in modules})
    knowledge: list[str] = []
    methods: list[str] = []
    comp_ops: list[str] = []
    validators: list[str] = []
    suppressed_descriptive: list[dict[str, str]] = []
    selected_set = set(selected_ids)

    for m_id in selected_ids:
        mod = modules.get(m_id)
        if not mod:
            continue
        for sb in mod.get("source_bindings", []):
            sid = sb.get("source_id") or sb.get("citation", "")
            if sid and sid not in knowledge:
                knowledge.append(sid)
        for meth in mod.get("professional_methods", []):
            if meth not in methods:
                methods.append(meth)
        for op in mod.get("computational_operations", []):
            if op not in comp_ops:
                comp_ops.append(op)
        for val in mod.get("required_validators", []):
            if val not in validators:
                validators.append(val)
        # Preserve distinction between descriptive_links and executable dependencies:
        # NEVER activate descriptive_links automatically; record them as suppressed neighbors.
        for desc in mod.get("descriptive_links", []):
            if desc not in selected_set:
                suppressed_descriptive.append({
                    "from_module": m_id,
                    "descriptive_neighbor": desc,
                    "disposition": "NOT_ACTIVATED_DESCRIPTIVE_ONLY",
                })

    return {
        "archs": archs,
        "knowledge": knowledge,
        "methods": methods,
        "comp_ops": comp_ops,
        "validators": validators,
        "suppressed_descriptive": suppressed_descriptive,
    }


class DeterministicRuleRouter(IntakeRouter):
    """
    Deterministic classifier using explicit user capability selection,
    structured tags, and exact/phrase activation_concepts matching.
    """

    name = "deterministic_rule_router_v0.2"

    def route(
        self,
        request: RoutingRequest,
        modules: dict[str, dict[str, Any]],
    ) -> RoutingDecision:
        text = " ".join([request.objective] + request.requested_deliverables + request.structured_tags).lower()
        tokens = set(_tokenize(text))
        selected: list[str] = []
        audit: list[dict[str, Any]] = []

        # 1. Explicit user capability selection always respected first
        for cap_id in request.explicit_capabilities:
            if cap_id in modules and cap_id not in selected:
                selected.append(cap_id)
                audit.append({"module_id": cap_id, "source": "explicit_user_selection", "score": 1.0})

        # 2. Deterministic concept matching
        for pid, mod in sorted(modules.items()):
            if request.explicit_architectures and mod.get("_architecture_id") not in request.explicit_architectures:
                continue
            if request.operation not in mod.get("ois_operations", []):
                continue
            hits = []
            for concept in mod.get("activation_concepts", []):
                c_low = concept.lower()
                if (" " in c_low and c_low in text) or (c_low in tokens):
                    hits.append(concept)
            if hits and pid not in selected:
                selected.append(pid)
                audit.append({
                    "module_id": pid,
                    "source": "deterministic_concept_match",
                    "matched_concepts": hits,
                    "score": round(min(1.0, 0.35 * len(hits)), 3),
                })

        facets = _collect_decision_facets(selected, modules, request)
        medium = _infer_medium(request.requested_deliverables, request.medium_hint)
        mode = request.mode_hint or (modules[selected[0]]["_modes"][0] if selected and modules[selected[0]].get("_modes") else "general")
        if not selected:
            status = "NO_MATCH_ESCALATE"
            conf = 0.0
            clar = [
                "No capability modules matched deterministically. Which architecture(s) (e.g., CKA, DKA) or specific deliverables should be targeted?"
            ]
        else:
            status = "MULTI_ARCH_ROUTED" if len(facets["archs"]) > 1 else "ROUTED"
            conf = round(max(a["score"] for a in audit), 3)
            clar = []

        return RoutingDecision(
            objective=request.objective,
            router_name=self.name,
            status=status,
            applicable_architectures=facets["archs"],
            applicable_capabilities=selected,
            required_knowledge=facets["knowledge"],
            required_deliverables=list(request.requested_deliverables),
            relevant_methods=facets["methods"],
            applicable_constraints=list(request.constraints),
            required_computational_operations=facets["comp_ops"],
            required_validators=facets["validators"],
            inferred_mode=mode,
            inferred_medium=medium,
            confidence=conf,
            clarification_questions=clar,
            suppressed_descriptive_neighbors=facets["suppressed_descriptive"],
            audit_trace=audit,
        )


class BoundedLocalSemanticRouter(IntakeRouter):
    """
    Bounded local TF-IDF cosine-similarity reference router in pure Python.
    Demonstrates the SemanticRouter interface without external model API calls.
    Explicitly documents that production semantic routing over 168+ capabilities
    requires embedding or model-assisted classification infrastructure.
    """

    name = "bounded_local_tfidf_semantic_router_v0.2"

    def __init__(self, similarity_threshold: float = 0.12, max_candidates: int = 6):
        self.similarity_threshold = similarity_threshold
        self.max_candidates = max_candidates

    def _module_doc(self, mod: dict[str, Any]) -> list[str]:
        parts = [
            mod.get("title", ""),
            " ".join(mod.get("activation_concepts", [])),
            " ".join(mod.get("_modes", [])),
            mod.get("_body", "")[:600],
        ]
        return _tokenize(" ".join(parts))

    def route(
        self,
        request: RoutingRequest,
        modules: dict[str, dict[str, Any]],
    ) -> RoutingDecision:
        q_tokens = _tokenize(" ".join([request.objective] + request.requested_deliverables + request.structured_tags))
        eligible = {
            pid: mod for pid, mod in modules.items()
            if request.operation in mod.get("ois_operations", [])
            and (not request.explicit_architectures or mod.get("_architecture_id") in request.explicit_architectures)
        }
        docs = {pid: self._module_doc(mod) for pid, mod in eligible.items()}
        n_docs = max(1, len(docs))

        df: dict[str, int] = {}
        for toks in docs.values():
            for t in set(toks):
                df[t] = df.get(t, 0) + 1

        def tfidf_vec(toks: list[str]) -> dict[str, float]:
            tf: dict[str, int] = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            return {t: (cnt / max(1, len(toks))) * (math.log((n_docs + 1) / (df.get(t, 0) + 1)) + 1.0) for t, cnt in tf.items()}

        q_vec = tfidf_vec(q_tokens)
        q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0

        scored: list[tuple[str, float]] = []
        for pid, toks in docs.items():
            d_vec = tfidf_vec(toks)
            d_norm = math.sqrt(sum(v * v for v in d_vec.values())) or 1.0
            dot = sum(q_vec[t] * d_vec.get(t, 0.0) for t in q_vec)
            sim = round(dot / (q_norm * d_norm), 4)
            if sim >= self.similarity_threshold:
                scored.append((pid, sim))

        scored.sort(key=lambda x: (-x[1], x[0]))
        selected = [pid for pid, _ in scored[: self.max_candidates]]
        audit = [{"module_id": pid, "source": "local_tfidf_cosine", "score": sim} for pid, sim in scored[: self.max_candidates]]
        facets = _collect_decision_facets(selected, modules, request)
        medium = _infer_medium(request.requested_deliverables, request.medium_hint)
        mode = request.mode_hint or (modules[selected[0]]["_modes"][0] if selected and modules[selected[0]].get("_modes") else "general")
        top_score = scored[0][1] if scored else 0.0

        if not selected:
            status = "NO_MATCH_ESCALATE"
            clar = ["No modules exceeded local TF-IDF similarity threshold; clarify domain or select modules explicitly."]
        elif top_score < 0.20:
            status = "UNCERTAIN_CLARIFICATION_REQUIRED"
            clar = [f"Low routing confidence ({top_score}); confirm whether {selected[:3]} match your intended scope."]
        else:
            status = "MULTI_ARCH_ROUTED" if len(facets["archs"]) > 1 else "ROUTED"
            clar = []

        return RoutingDecision(
            objective=request.objective,
            router_name=self.name,
            status=status,
            applicable_architectures=facets["archs"],
            applicable_capabilities=selected,
            required_knowledge=facets["knowledge"],
            required_deliverables=list(request.requested_deliverables),
            relevant_methods=facets["methods"],
            applicable_constraints=list(request.constraints),
            required_computational_operations=facets["comp_ops"],
            required_validators=facets["validators"],
            inferred_mode=mode,
            inferred_medium=medium,
            confidence=top_score,
            clarification_questions=clar,
            suppressed_descriptive_neighbors=facets["suppressed_descriptive"],
            audit_trace=audit,
            semantic_infrastructure_note=(
                "Bounded local TF-IDF cosine reference only; dense neural embeddings or model-assisted "
                "classification are required for synonym-heavy cross-portfolio routing at 168+ capabilities."
            ),
        )


class HybridRouter(IntakeRouter):
    """
    Combines Explicit User Selection + DeterministicRuleRouter + BoundedLocalSemanticRouter
    (or any injected semantic/model-assisted router) with uncertainty & clarification gating.
    """

    name = "hybrid_router_v0.2"

    def __init__(
        self,
        deterministic_router: IntakeRouter | None = None,
        semantic_router: IntakeRouter | None = None,
        confidence_threshold: float = 0.25,
    ):
        self.det = deterministic_router or DeterministicRuleRouter()
        self.sem = semantic_router or BoundedLocalSemanticRouter()
        self.confidence_threshold = confidence_threshold

    def route(
        self,
        request: RoutingRequest,
        modules: dict[str, dict[str, Any]],
    ) -> RoutingDecision:
        det_res = self.det.route(request, modules)
        sem_res = self.sem.route(request, modules)

        combined_scores: dict[str, float] = {}
        audit: list[dict[str, Any]] = []

        for entry in det_res.audit_trace:
            mid = entry["module_id"]
            combined_scores[mid] = max(combined_scores.get(mid, 0.0), float(entry["score"]))
            audit.append({**entry, "channel": "deterministic"})

        for entry in sem_res.audit_trace:
            mid = entry["module_id"]
            # Semantic channel augments when deterministic found nothing or adds strong multi-arch hits
            if mid not in combined_scores and (float(entry["score"]) >= self.confidence_threshold or not det_res.applicable_capabilities):
                combined_scores[mid] = float(entry["score"])
                audit.append({**entry, "channel": "semantic"})

        ranked = sorted(combined_scores.items(), key=lambda x: (-x[1], x[0]))
        selected = [mid for mid, _ in ranked]
        facets = _collect_decision_facets(selected, modules, request)
        top_conf = ranked[0][1] if ranked else 0.0
        medium = _infer_medium(request.requested_deliverables, request.medium_hint)
        mode = request.mode_hint or det_res.inferred_mode

        clar: list[str] = []
        if not selected:
            status = "NO_MATCH_ESCALATE"
            clar.append("Hybrid router found no matching capability modules; please specify target architecture or capabilities.")
        elif top_conf < self.confidence_threshold and not request.explicit_capabilities:
            status = "UNCERTAIN_CLARIFICATION_REQUIRED"
            clar.append(
                f"Top routing score ({top_conf}) is below confidence threshold ({self.confidence_threshold}); "
                f"please confirm candidate modules {selected[:4]}."
            )
        else:
            status = "MULTI_ARCH_ROUTED" if len(facets["archs"]) > 1 else "ROUTED"

        return RoutingDecision(
            objective=request.objective,
            router_name=self.name,
            status=status,
            applicable_architectures=facets["archs"],
            applicable_capabilities=selected,
            required_knowledge=facets["knowledge"],
            required_deliverables=list(request.requested_deliverables),
            relevant_methods=facets["methods"],
            applicable_constraints=list(request.constraints),
            required_computational_operations=facets["comp_ops"],
            required_validators=facets["validators"],
            inferred_mode=mode,
            inferred_medium=medium,
            confidence=round(top_conf, 4),
            clarification_questions=clar,
            suppressed_descriptive_neighbors=facets["suppressed_descriptive"],
            audit_trace=audit,
            semantic_infrastructure_note=sem_res.semantic_infrastructure_note,
        )
