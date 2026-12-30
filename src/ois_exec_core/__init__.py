"""
OIS PLATFORM — Shared Execution Core v0.2.1 (Isolated Development Candidate)
Version: 0.2.1-candidate

STATUS NOTICE:
  - Isolated development candidate only; NOT production-ready.
  - Does NOT constitute formal OIS v5.0 conformance or certification.
  - Preserves v0.1, v0.2, canonical OIS v5.0, CKA, and DKA baselines unchanged.
"""

__version__ = "0.2.1-candidate"
__status__ = "DEVELOPMENT_CANDIDATE_NOT_PRODUCTION_READY"

from .identifiers import (
    IdentifierValidationError,
    PathBoundaryError,
    resolve_jailed_path,
    scrub_internal_paths,
    validate_safe_filename,
    validate_safe_id,
)
from .validation_utils import (
    validate_json_schema,
    validate_structured_config,
    validate_csv_integrity,
    validate_referential_integrity,
    validate_graph_acyclicity,
    validate_tree_structure,
    validate_artifact_manifest,
    compute_sha256,
    verify_file_hashes,
    validate_controlled_values,
    validate_required_properties,
    validate_csv_table,
    validate_markdown_structure_and_substance,
    validate_wcag_contrast,
    validate_source_and_evidence_integrity,
    contrast_ratio,
)
from .validator_registry import (
    ValidatorSpec,
    ValidatorExecutionResult,
    ValidatorRegistry,
    ValidatorRegistrationError,
    ValidatorAuthorizationError,
)
from .execution_history import (
    AppendOnlyHistoryStore,
    HistoryAwareCorrectionLoop,
    SnapshotRecord,
    CorrectionRecord,
)
from .contracts import (
    DeliverableSpec,
    CrossFileRule,
    DeliverableContract,
    CompletionEngine,
    CompletionStatus,
    DefectCategory,
    evaluate_manifest_completeness,
)
from .registry import (
    FunctionalArchitectureDescriptor,
    ModuleRegistry,
    MultiArchitectureRegistry,
)
from .router import (
    IntakeRouter,
    RoutingRequest,
    RoutingDecision,
    DeterministicRuleRouter,
    BoundedLocalSemanticRouter,
    HybridRouter,
)
from .compiler import (
    ExecutionCompiler,
    MultiArchitectureCompiler,
    CompilationError,
)
from .context_efficiency import (
    ContextBudgetEstimator,
    ExternalDataOffloader,
)
from .execution_plan import (
    ExecutionStage,
    ExecutionPlan,
    BoundedLocalPlanRunner,
)
from .security_broker import (
    PolicyGuard,
    load_policy,
    DEFAULT_OIS_POLICY,
    VALID_MCP_PERMISSIONS,
    VALID_BROKER_PERMISSIONS,
    TrustedHostAuthContext,
    HostSecurityBrokerServer,
    BrokerClient,
    BrokerSecurityError,
    redact_secrets,
)
from .evidence import (
    ClaimMapping,
    EvidenceSource,
    LayeredEvidenceEvaluator,
)
from .canonical_verifier import (
    PortableCanonicalVerifier,
    CanonicalVerificationError,
    CANONICAL_OIS_V5_PDF_SHA256,
    CANONICAL_AUTHORITY_DECLARATION_SHA256,
    compute_file_sha256,
)
from .instrumentation import (
    ExecutionInstrumentation,
    ExecutionReceipt,
)
from .mcp_adapter import (
    LocalMCPAdapter,
    MCPToolDefinition,
    INTERNAL_ONLY_OPERATIONS,
)

__all__ = [
    "__version__",
    "__status__",
    "IdentifierValidationError",
    "PathBoundaryError",
    "resolve_jailed_path",
    "scrub_internal_paths",
    "validate_safe_filename",
    "validate_safe_id",
    "validate_json_schema",
    "validate_structured_config",
    "validate_csv_integrity",
    "validate_referential_integrity",
    "validate_graph_acyclicity",
    "validate_tree_structure",
    "validate_artifact_manifest",
    "compute_sha256",
    "verify_file_hashes",
    "validate_controlled_values",
    "validate_required_properties",
    "validate_csv_table",
    "validate_markdown_structure_and_substance",
    "validate_wcag_contrast",
    "validate_source_and_evidence_integrity",
    "contrast_ratio",
    "ValidatorSpec",
    "ValidatorExecutionResult",
    "ValidatorRegistry",
    "ValidatorRegistrationError",
    "ValidatorAuthorizationError",
    "AppendOnlyHistoryStore",
    "HistoryAwareCorrectionLoop",
    "SnapshotRecord",
    "CorrectionRecord",
    "DeliverableSpec",
    "CrossFileRule",
    "DeliverableContract",
    "CompletionEngine",
    "CompletionStatus",
    "DefectCategory",
    "evaluate_manifest_completeness",
    "FunctionalArchitectureDescriptor",
    "ModuleRegistry",
    "MultiArchitectureRegistry",
    "IntakeRouter",
    "RoutingRequest",
    "RoutingDecision",
    "DeterministicRuleRouter",
    "BoundedLocalSemanticRouter",
    "HybridRouter",
    "ExecutionCompiler",
    "MultiArchitectureCompiler",
    "CompilationError",
    "ContextBudgetEstimator",
    "ExternalDataOffloader",
    "ExecutionStage",
    "ExecutionPlan",
    "BoundedLocalPlanRunner",
    "PolicyGuard",
    "load_policy",
    "DEFAULT_OIS_POLICY",
    "VALID_MCP_PERMISSIONS",
    "VALID_BROKER_PERMISSIONS",
    "TrustedHostAuthContext",
    "HostSecurityBrokerServer",
    "BrokerClient",
    "BrokerSecurityError",
    "redact_secrets",
    "ClaimMapping",
    "EvidenceSource",
    "LayeredEvidenceEvaluator",
    "PortableCanonicalVerifier",
    "CanonicalVerificationError",
    "CANONICAL_OIS_V5_PDF_SHA256",
    "CANONICAL_AUTHORITY_DECLARATION_SHA256",
    "compute_file_sha256",
    "ExecutionInstrumentation",
    "ExecutionReceipt",
    "LocalMCPAdapter",
    "MCPToolDefinition",
    "INTERNAL_ONLY_OPERATIONS",
]
