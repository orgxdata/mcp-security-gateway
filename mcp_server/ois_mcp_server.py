#!/usr/bin/env python3
"""
OIS PLATFORM — Unified Cross-Platform MCP Server Launcher (v0.2.3-patch11).

Enforces fail-closed startup for public exposure:
  - Refuses to start if zero authentication is configured.
  - Refuses to start if OAuth 2.1 is enabled without OIS_MCP_OAUTH_OWNER_PASSCODE (>=12 chars).
  - Refuses to start if OAuth 2.1 is publicly exposed (non-loopback issuer URL) without
    explicit exact registered redirect URIs in OIS_MCP_OAUTH_REDIRECT_URIS / --oauth-redirect-uris.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from typing import Any

import uvicorn

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
MCP_DIR = Path(__file__).resolve().parent
for p in (str(SRC_DIR), str(MCP_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from ois_exec_core import (
    CompletionEngine,
    LocalMCPAdapter,
    MultiArchitectureCompiler,
    PolicyGuard,
    ValidatorRegistry,
)
from ois_exec_core.adapters import (
    build_federated_cka_dka_registry,
    register_cka_validators,
    register_dka_validators,
)
from ois_mcp_http_server import (
    OISStreamableHTTPMCPApp,
    RemoteServerConfig,
    hash_bearer_token,
    is_loopback_url,
    load_token_registry,
)
from ois_mcp_stdio_server import (
    DEFAULT_CKA_MODULES_DIR,
    DEFAULT_DATASETS_CONFIG,
    DEFAULT_DKA_MODULES_DIR,
    DEFAULT_DKA_SCHEMA_PATH,
    DEFAULT_WORKSPACE_DIR,
    OISMCPStdioServer,
    build_default_contracts,
    load_auth_config,
    load_registered_datasets,
)


def _split_csv_env(val: str | None) -> set[str]:
    if not val:
        return set()
    return {item.strip() for item in val.split(",") if item.strip()}


def build_core_adapter(args: argparse.Namespace) -> LocalMCPAdapter:
    fed, load_errors = build_federated_cka_dka_registry(
        Path(args.cka_modules_dir),
        Path(args.dka_modules_dir),
        Path(args.dka_schema_path),
    )
    if load_errors:
        sys.stderr.write(f"[ois-mcp-server] WARNING: module load errors: {load_errors}\n")
        sys.stderr.flush()

    vreg = ValidatorRegistry()
    register_cka_validators(vreg)
    register_dka_validators(vreg)
    compiler = MultiArchitectureCompiler(fed, PolicyGuard())
    completion_engine = CompletionEngine(vreg)
    contracts = build_default_contracts()
    datasets = load_registered_datasets(Path(args.datasets_config) if args.datasets_config else None)

    return LocalMCPAdapter(
        federated_registry=fed,
        compiler=compiler,
        validator_registry=vreg,
        completion_engine=completion_engine,
        workspace_dir=Path(args.workspace_dir),
        contracts=contracts,
        registered_datasets=datasets,
    )


def main() -> int:
    default_port = int(os.environ.get("OIS_MCP_PORT", os.environ.get("PORT", "8080")))
    parser = argparse.ArgumentParser(description="OIS PLATFORM Unified MCP Server (v0.2.3-patch11)")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default=os.environ.get("OIS_MCP_TRANSPORT", "streamable-http"))
    parser.add_argument("--host", default=os.environ.get("OIS_MCP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument("--mcp-path", default=os.environ.get("OIS_MCP_PATH", "/mcp"))
    parser.add_argument("--profile", choices=["remote_safe", "remote_full"], default=os.environ.get("OIS_MCP_PROFILE", "remote_safe"))
    parser.add_argument("--workspace-dir", default=str(DEFAULT_WORKSPACE_DIR))
    parser.add_argument("--cka-modules-dir", default=str(DEFAULT_CKA_MODULES_DIR))
    parser.add_argument("--dka-modules-dir", default=str(DEFAULT_DKA_MODULES_DIR))
    parser.add_argument("--dka-schema-path", default=str(DEFAULT_DKA_SCHEMA_PATH))
    parser.add_argument("--datasets-config", default=str(DEFAULT_DATASETS_CONFIG) if DEFAULT_DATASETS_CONFIG.exists() else None)
    parser.add_argument("--auth-config", default=None, help="Trusted host auth JSON for stdio transport")
    parser.add_argument("--auth-tokens-file", default=os.environ.get("OIS_MCP_AUTH_TOKENS_FILE"))
    parser.add_argument("--allowed-hosts", default=os.environ.get("OIS_MCP_ALLOWED_HOSTS", ""))
    parser.add_argument("--allowed-origins", default=os.environ.get("OIS_MCP_ALLOWED_ORIGINS", ""))
    parser.add_argument("--rate-limit-rpm", type=int, default=int(os.environ.get("OIS_MCP_RATE_LIMIT_RPM", "60")))
    parser.add_argument("--oauth-rate-limit-rpm", type=int, default=int(os.environ.get("OIS_MCP_OAUTH_RATE_LIMIT_RPM", "30")))
    parser.add_argument("--oauth-issuer-url", default=os.environ.get("OIS_MCP_OAUTH_ISSUER_URL"))
    parser.add_argument("--oauth-client-id", default=os.environ.get("OIS_MCP_OAUTH_CLIENT_ID"))
    parser.add_argument("--oauth-redirect-uris", default=os.environ.get("OIS_MCP_OAUTH_REDIRECT_URIS", ""))
    parser.add_argument("--audit-output", default=None)
    args = parser.parse_args()

    adapter = build_core_adapter(args)

    if args.transport == "stdio":
        auth_ctx = load_auth_config(Path(args.auth_config) if args.auth_config else None)
        srv = OISMCPStdioServer(
            adapter=adapter,
            auth_context=auth_ctx,
            audit_output_path=Path(args.audit_output) if args.audit_output else None,
        )
        return srv.serve_stdio()

    token_reg = load_token_registry(
        tokens_file=Path(args.auth_tokens_file) if args.auth_tokens_file else None,
        profile=args.profile,
    )
    oauth_secret_env = os.environ.get("OIS_MCP_OAUTH_CLIENT_SECRET", "").strip()
    oauth_passcode_env = os.environ.get("OIS_MCP_OAUTH_OWNER_PASSCODE", "").strip()
    exact_redirects = frozenset(_split_csv_env(args.oauth_redirect_uris))
    oauth_partial = bool(args.oauth_issuer_url or args.oauth_client_id or oauth_secret_env or oauth_passcode_env or exact_redirects)
    oauth_configured = bool(args.oauth_issuer_url and args.oauth_client_id and oauth_secret_env and len(oauth_passcode_env) >= 12)

    if oauth_partial and not oauth_configured:
        sys.stderr.write(
            "[ois-mcp-server] REFUSING TO START: Incomplete OAuth 2.1 configuration. "
            "OIS_MCP_OAUTH_ISSUER_URL, OIS_MCP_OAUTH_CLIENT_ID, OIS_MCP_OAUTH_CLIENT_SECRET, "
            "and OIS_MCP_OAUTH_OWNER_PASSCODE (>=12 chars) are ALL required.\n"
        )
        return 2

    if oauth_configured and not is_loopback_url(args.oauth_issuer_url) and not exact_redirects:
        sys.stderr.write(
            "[ois-mcp-server] REFUSING TO START: Public OAuth exposure requires explicit exact "
            "registered redirect URIs via OIS_MCP_OAUTH_REDIRECT_URIS or --oauth-redirect-uris.\n"
        )
        return 2

    if not token_reg and not oauth_configured:
        sys.stderr.write(
            "[ois-mcp-server] REFUSING TO START: No authentication configured. "
            "Set OIS_MCP_AUTH_TOKEN / --auth-tokens-file and/or complete OAuth 2.1 env vars.\n"
        )
        return 2

    cfg = RemoteServerConfig(
        host=args.host,
        port=args.port,
        mcp_path=args.mcp_path,
        profile=args.profile,
        allowed_hosts=_split_csv_env(args.allowed_hosts),
        allowed_origins=_split_csv_env(args.allowed_origins),
        token_hash_registry=token_reg,
        rate_limit_rpm=args.rate_limit_rpm,
        oauth_rate_limit_rpm=args.oauth_rate_limit_rpm,
        oauth_issuer_url=args.oauth_issuer_url if oauth_configured else None,
        oauth_client_id=args.oauth_client_id if oauth_configured else None,
        oauth_client_secret_sha256=hash_bearer_token(oauth_secret_env) if oauth_configured else None,
        oauth_owner_passcode_sha256=hash_bearer_token(oauth_passcode_env) if oauth_configured else None,
        oauth_exact_redirect_uris=exact_redirects,
        audit_log_path=Path(args.audit_output) if args.audit_output else None,
    )
    mcp_http = OISStreamableHTTPMCPApp(adapter=adapter, config=cfg)
    asgi_app = mcp_http.build_asgi_app()
    sys.stderr.write(
        f"[ois-mcp-server] Starting Streamable HTTP v0.2.3-patch11 on http://{cfg.host}:{cfg.port}{cfg.mcp_path} "
        f"(profile={cfg.profile}, bearer_tokens={len(token_reg)}, oauth_enabled={oauth_configured}, "
        f"exact_redirects={len(exact_redirects)}, allowed_hosts={sorted(cfg.allowed_hosts)})\n"
    )
    sys.stderr.flush()
    uvicorn.run(asgi_app, host=cfg.host, port=cfg.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
