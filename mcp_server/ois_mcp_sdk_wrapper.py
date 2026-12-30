#!/usr/bin/env python3
"""
OIS PLATFORM — Cross-Platform Official MCP Python SDK Entry Point (v0.2.3-remote-dev).

Fully compatible with BOTH:
  - Official MCP Python SDK v2.x (tested design against v2.3.0 breaking changes):
      * Lowlevel `Server` constructor `on_list_tools`, `on_call_tool`, `on_list_resources`,
        `on_list_resource_templates`, `on_read_resource` parameters (replacing removed v1
        decorators such as `@server.list_tools()`).
      * Explicit `types.ListToolsResult`, `types.CallToolResult(..., isError=...)`,
        `types.ListResourcesResult`, `types.ListResourceTemplatesResult`, `types.ReadResourceResult`
        return types (v2 removed automatic bare-list return wrapping).
      * Detects `mcp.server.mcpserver.MCPServer` (renamed from v1 `FastMCP`).
  - Official MCP Python SDK v1.x (decorator-based `mcp.server.lowlevel.Server`).

Auto-resolves bundled CKA Phase V modules, DKA Phase I modules, DKA schema, and relative
dataset paths automatically on Windows, macOS, and Linux.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import importlib.metadata
import importlib.util
import inspect
import itertools
import json
from pathlib import Path
import sys
from typing import Any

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
    TrustedHostAuthContext,
    ValidatorRegistry,
)
from ois_exec_core.adapters import (
    build_federated_cka_dka_registry,
    register_cka_validators,
    register_dka_validators,
)
from ois_mcp_stdio_server import (
    DEFAULT_CKA_MODULES_DIR,
    DEFAULT_DATASETS_CONFIG,
    DEFAULT_DKA_MODULES_DIR,
    DEFAULT_DKA_SCHEMA_PATH,
    DEFAULT_WORKSPACE_DIR,
    SERVER_NAME,
    SERVER_VERSION,
    build_default_contracts,
    load_auth_config,
    load_registered_datasets,
)


def check_official_sdk_available() -> dict[str, Any]:
    """Detect installed `mcp` Python SDK version and v1 vs v2 API surface."""
    try:
        mcp_mod = importlib.import_module("mcp")
        try:
            version = importlib.metadata.version("mcp")
        except importlib.metadata.PackageNotFoundError:
            version = getattr(mcp_mod, "__version__", "unknown")

        major = 0
        try:
            major = int(str(version).split(".")[0])
        except ValueError:
            pass

        has_lowlevel = importlib.util.find_spec("mcp.server.lowlevel") is not None
        has_mcpserver_v2 = importlib.util.find_spec("mcp.server.mcpserver") is not None
        has_stdio = importlib.util.find_spec("mcp.server.stdio") is not None
        has_streamable = importlib.util.find_spec("mcp.server.streamable_http") is not None

        api_generation = "v2" if (major >= 2 or has_mcpserver_v2) else "v1"
        return {
            "available": True,
            "version": version,
            "api_generation": api_generation,
            "has_lowlevel_server": has_lowlevel,
            "has_mcpserver_v2": has_mcpserver_v2,
            "has_stdio_transport": has_stdio,
            "has_streamable_http": has_streamable,
            "platform": sys.platform,
            "python_version": sys.version.split()[0],
        }
    except ImportError as exc:
        return {
            "available": False,
            "error": str(exc),
            "platform": sys.platform,
            "python_version": sys.version.split()[0],
            "install_command": "pip install 'mcp>=2.0.0,<3.0.0'",
            "fallback": "Use ois_mcp_server.py --transport stdio|streamable-http when offline.",
        }


def build_adapter_from_args(args: argparse.Namespace) -> tuple[LocalMCPAdapter, TrustedHostAuthContext]:
    fed, load_errors = build_federated_cka_dka_registry(
        Path(args.cka_modules_dir),
        Path(args.dka_modules_dir),
        Path(args.dka_schema_path),
    )
    if load_errors:
        sys.stderr.write(f"[ois-mcp-sdk] WARNING: module load errors: {load_errors}\n")
        sys.stderr.flush()

    vreg = ValidatorRegistry()
    register_cka_validators(vreg)
    register_dka_validators(vreg)
    compiler = MultiArchitectureCompiler(fed, PolicyGuard())
    completion_engine = CompletionEngine(vreg)
    contracts = build_default_contracts()
    datasets = load_registered_datasets(Path(args.datasets_config) if args.datasets_config else None)

    adapter = LocalMCPAdapter(
        federated_registry=fed,
        compiler=compiler,
        validator_registry=vreg,
        completion_engine=completion_engine,
        workspace_dir=Path(args.workspace_dir),
        contracts=contracts,
        registered_datasets=datasets,
    )
    auth_ctx = load_auth_config(Path(args.auth_config) if args.auth_config else None)
    return adapter, auth_ctx


def build_sdk_handlers_and_server(
    server_cls: Any,
    types_mod: Any,
    adapter: LocalMCPAdapter,
    auth_context: TrustedHostAuthContext,
) -> tuple[Any, dict[str, Any], str]:
    """
    Constructs and binds an official MCP SDK lowlevel `Server` compatible with BOTH:
      - MCP Python SDK v2.x (`2.3.0`): uses constructor `on_*` params & typed `*Result` returns
      - MCP Python SDK v1.x: uses `@server.list_tools()` / `@server.call_tool()` decorators
    Returns `(server_instance, handlers_dict, api_generation)`.
    """
    req_counter = itertools.count(1)
    sig_params = set(inspect.signature(server_cls.__init__).parameters.keys())
    is_v2_on_params = "on_list_tools" in sig_params

    def _build_tools_list() -> list[Any]:
        resp = adapter.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": next(req_counter), "method": "tools/list"},
            auth_context=auth_context,
        )
        if "error" in resp:
            raise PermissionError(f"[{resp['error']['code']}] {resp['error']['message']}")
        tools_out = []
        for t in resp["result"]["tools"]:
            kwargs: dict[str, Any] = {
                "name": t["name"],
                "description": t["description"],
                "inputSchema": t["inputSchema"],
            }
            if hasattr(types_mod, "ToolAnnotations") and "annotations" in t:
                kwargs["annotations"] = types_mod.ToolAnnotations(**t["annotations"])
            tools_out.append(types_mod.Tool(**kwargs))
        return tools_out

    def _exec_tool(name: str, arguments: dict[str, Any] | None) -> tuple[list[Any], dict[str, Any] | None, bool]:
        resp = adapter.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": next(req_counter),
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}},
            },
            auth_context=auth_context,
        )
        if "error" in resp:
            err_text = json.dumps({"isError": True, "error": resp["error"]}, sort_keys=True)
            return [types_mod.TextContent(type="text", text=err_text)], None, True
        structured = resp["result"]
        return [types_mod.TextContent(type="text", text=json.dumps(structured, sort_keys=True))], structured, False

    def _build_resources() -> list[Any]:
        resp = adapter.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": next(req_counter), "method": "resources/list"},
            auth_context=auth_context,
        )
        if "error" in resp:
            raise PermissionError(f"[{resp['error']['code']}] {resp['error']['message']}")
        return [
            types_mod.Resource(
                uri=r["uri"],
                name=r["name"],
                description=r.get("description", ""),
                mimeType=r.get("mimeType", "text/plain"),
            )
            for r in resp["result"]["resources"]
        ]

    def _build_resource_templates() -> list[Any]:
        resp = adapter.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": next(req_counter), "method": "resources/templates/list"},
            auth_context=auth_context,
        )
        if "error" in resp:
            raise PermissionError(f"[{resp['error']['code']}] {resp['error']['message']}")
        return [
            types_mod.ResourceTemplate(
                uriTemplate=r["uriTemplate"],
                name=r["name"],
                description=r.get("description", ""),
                mimeType=r.get("mimeType", "text/plain"),
            )
            for r in resp["result"]["resourceTemplates"]
        ]

    def _read_resource_text(uri_str: str) -> tuple[str, str]:
        resp = adapter.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": next(req_counter),
                "method": "resources/read",
                "params": {"uri": uri_str},
            },
            auth_context=auth_context,
        )
        if "error" in resp:
            raise PermissionError(f"[{resp['error']['code']}] {resp['error']['message']}")
        contents = resp["result"].get("contents", [])
        if not contents:
            return "", "text/plain"
        return contents[0].get("text", ""), contents[0].get("mimeType", "text/plain")

    if is_v2_on_params:
        # MCP Python SDK v2.x (`2.3.0`) native API: constructor `on_*` handlers + typed Result objects
        async def on_list_tools(ctx: Any, params: Any = None) -> Any:
            return types_mod.ListToolsResult(tools=_build_tools_list())

        async def on_call_tool(ctx: Any, params: Any) -> Any:
            name = getattr(params, "name", None) if not isinstance(params, dict) else params.get("name")
            arguments = getattr(params, "arguments", None) if not isinstance(params, dict) else params.get("arguments")
            content, structured, is_err = _exec_tool(str(name or ""), arguments)
            kwargs: dict[str, Any] = {"content": content, "isError": is_err}
            if structured is not None and "structuredContent" in getattr(types_mod.CallToolResult, "model_fields", getattr(types_mod.CallToolResult, "__annotations__", {})):
                kwargs["structuredContent"] = structured
            return types_mod.CallToolResult(**kwargs)

        async def on_list_resources(ctx: Any, params: Any = None) -> Any:
            return types_mod.ListResourcesResult(resources=_build_resources())

        async def on_list_resource_templates(ctx: Any, params: Any = None) -> Any:
            return types_mod.ListResourceTemplatesResult(resourceTemplates=_build_resource_templates())

        async def on_read_resource(ctx: Any, params: Any) -> Any:
            uri = str(getattr(params, "uri", None) if not isinstance(params, dict) else params.get("uri", ""))
            text, mime = _read_resource_text(uri)
            return types_mod.ReadResourceResult(
                contents=[types_mod.TextResourceContents(uri=uri, mimeType=mime, text=text)]
            )

        ctor_kwargs: dict[str, Any] = {"on_list_tools": on_list_tools, "on_call_tool": on_call_tool}
        if "on_list_resources" in sig_params:
            ctor_kwargs["on_list_resources"] = on_list_resources
        if "on_list_resource_templates" in sig_params:
            ctor_kwargs["on_list_resource_templates"] = on_list_resource_templates
        if "on_read_resource" in sig_params:
            ctor_kwargs["on_read_resource"] = on_read_resource

        server = server_cls(SERVER_NAME, **ctor_kwargs)
        return server, {
            "on_list_tools": on_list_tools,
            "on_call_tool": on_call_tool,
            "on_list_resources": on_list_resources,
            "on_list_resource_templates": on_list_resource_templates,
            "on_read_resource": on_read_resource,
        }, "v2"

    # Legacy MCP Python SDK v1.x decorator API
    server = server_cls(SERVER_NAME)

    @server.list_tools()
    async def _v1_list_tools() -> list[Any]:
        return _build_tools_list()

    @server.call_tool()
    async def _v1_call_tool(name: str, arguments: dict[str, Any] | None) -> list[Any]:
        content, _, _ = _exec_tool(name, arguments)
        return content

    @server.list_resources()
    async def _v1_list_resources() -> list[Any]:
        return _build_resources()

    @server.list_resource_templates()
    async def _v1_list_resource_templates() -> list[Any]:
        return _build_resource_templates()

    @server.read_resource()
    async def _v1_read_resource(uri: Any) -> str:
        text, _ = _read_resource_text(str(uri))
        return text

    return server, {
        "list_tools": _v1_list_tools,
        "call_tool": _v1_call_tool,
        "list_resources": _v1_list_resources,
        "list_resource_templates": _v1_list_resource_templates,
        "read_resource": _v1_read_resource,
    }, "v1"


async def run_with_official_sdk_stdio(adapter: LocalMCPAdapter, auth_context: TrustedHostAuthContext) -> None:
    from mcp.server.lowlevel import Server  # type: ignore
    from mcp.server.stdio import stdio_server  # type: ignore
    import mcp.types as types  # type: ignore

    server, _, api_gen = build_sdk_handlers_and_server(Server, types, adapter, auth_context)
    sys.stderr.write(f"[ois-mcp-sdk] Running official MCP SDK stdio server (api_generation={api_gen})\n")
    sys.stderr.flush()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> int:
    parser = argparse.ArgumentParser(description="OIS PLATFORM Cross-Platform Official MCP Python SDK Entry Point (v0.2.3-remote-dev)")
    parser.add_argument("--check-only", action="store_true", help="Report official MCP SDK availability, bundled modules, and exit")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--workspace-dir", default=str(DEFAULT_WORKSPACE_DIR))
    parser.add_argument("--cka-modules-dir", default=str(DEFAULT_CKA_MODULES_DIR))
    parser.add_argument("--dka-modules-dir", default=str(DEFAULT_DKA_MODULES_DIR))
    parser.add_argument("--dka-schema-path", default=str(DEFAULT_DKA_SCHEMA_PATH))
    parser.add_argument("--auth-config", default=None)
    parser.add_argument("--datasets-config", default=str(DEFAULT_DATASETS_CONFIG) if DEFAULT_DATASETS_CONFIG.exists() else None)
    parser.add_argument("--audit-output", default=None)
    parser.add_argument("--allow-builtin-fallback", action="store_true")
    args = parser.parse_args()

    sdk_status = check_official_sdk_available()
    bundled_check = {
        "cka_modules_dir_exists": Path(args.cka_modules_dir).exists(),
        "dka_modules_dir_exists": Path(args.dka_modules_dir).exists(),
        "dka_schema_exists": Path(args.dka_schema_path).exists(),
        "datasets_config_exists": bool(args.datasets_config and Path(args.datasets_config).exists()),
    }
    if args.check_only:
        print(json.dumps({
            "server": SERVER_NAME,
            "version": SERVER_VERSION,
            "sdk": sdk_status,
            "bundled_dependencies": bundled_check,
        }, indent=2))
        return 0

    if not sdk_status["available"]:
        if args.allow_builtin_fallback and args.transport == "stdio":
            from ois_mcp_stdio_server import OISMCPStdioServer
            adapter, auth_ctx = build_adapter_from_args(args)
            srv = OISMCPStdioServer(
                adapter=adapter,
                auth_context=auth_ctx,
                audit_output_path=Path(args.audit_output) if args.audit_output else None,
            )
            return srv.serve_stdio()
        sys.stderr.write(
            f"[ois-mcp-sdk] ERROR: Official `mcp` Python SDK is not installed ({sdk_status['error']}). "
            f"Install with `{sdk_status['install_command']}` or pass --allow-builtin-fallback.\n"
        )
        return 2

    adapter, auth_ctx = build_adapter_from_args(args)
    if args.transport == "stdio":
        asyncio.run(run_with_official_sdk_stdio(adapter, auth_ctx))
        return 0

    sys.stderr.write("[ois-mcp-sdk] For authenticated Streamable HTTP with Bearer + OAuth 2.1 + DNS rebinding protection, run: python mcp_server/ois_mcp_server.py --transport streamable-http\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
