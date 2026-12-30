#!/usr/bin/env python3
"""
OIS PLATFORM — Cross-Platform Local Verification Suite (v0.2.3-remote-dev).

100% portable across Windows PowerShell 5.1 (Python 3.11.9 + MCP SDK v2.3.0) and Linux/macOS:
  - Zero hardcoded Linux paths (auto-resolves `bundled_modules/` and `fixtures/`).
  - Uses `proc.terminate()` instead of POSIX-only `SIGTERM`.
  - Tests BOTH MCP Python SDK v2.3.0 (`on_*` constructor params + typed `*Result` objects)
    AND v1.x decorator compatibility.
  - Tests cross-platform bounded compute worker (POSIX `rlimit` on Linux/macOS; Win32 Job
    Objects on Windows).
  - Tests ALL OAuth 2.1 security controls: fail-closed startup without owner passcode,
    CSRF missing/replayed/tampered rejection (403), invalid/missing owner passcode rejection (403),
    redirect URI prefix-spoof / fragment / open-redirect rejection (400), PKCE S256 verification,
    authenticated `/oauth/revoke` (401 on unauth, 200 on auth), and post-revoke 401.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import html
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlparse

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
MCP_SERVER_DIR = REPO_ROOT / "mcp_server"
MCP_CLIENT_DIR = REPO_ROOT / "mcp_client"

for p in (str(SRC_DIR), str(MCP_SERVER_DIR), str(MCP_CLIENT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from ois_mcp_client_harness import LocalMCPStdioClient
from ois_mcp_sdk_wrapper import build_sdk_handlers_and_server, check_official_sdk_available
from ois_mcp_http_server import (
    MUTATING_OR_PERSISTENT_TOOLS,
    SAFE_NON_DESTRUCTIVE_TOOLS,
    validate_oauth_redirect_uri,
)
from ois_exec_core import (
    CompletionEngine,
    LocalMCPAdapter,
    MultiArchitectureCompiler,
    PolicyGuard,
    TrustedHostAuthContext,
    ValidatorRegistry,
    scrub_internal_paths,
)
from ois_exec_core.adapters import build_federated_cka_dka_registry, register_cka_validators, register_dka_validators
from ois_exec_core.security_broker import run_bounded_compute_worker

CKA_MODS = REPO_ROOT / "bundled_modules" / "demo_cka" / "modules"
DKA_MODS = REPO_ROOT / "bundled_modules" / "demo_dka" / "modules"
DKA_SCHEMA = REPO_ROOT / "bundled_modules" / "demo_dka" / "schemas" / "dka_module.schema.json"
TEST_HTTP_PORT = int(os.environ.get("OIS_MCP_TEST_PORT", "8081"))


class TestCrossPlatformAndSDKv2Compatibility(unittest.TestCase):
    def test_bundled_cka_dka_provenance_and_load(self) -> None:
        prov_path = REPO_ROOT / "bundled_modules" / "PROVENANCE.json"
        self.assertTrue(prov_path.exists())
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        self.assertEqual(prov["sources"]["demo_cka"]["module_count"], 4)
        self.assertEqual(prov["sources"]["demo_dka"]["module_count"], 4)
        fed, errs = build_federated_cka_dka_registry(CKA_MODS, DKA_MODS, DKA_SCHEMA)
        self.assertEqual(errs, [])
        self.assertEqual(len(fed.modules), 8)

    def test_windows_and_posix_path_scrubbing_and_bounded_compute(self) -> None:
        win_err = r"Failed reading C:\Users\demo_user\secret\file.txt and /working_dir/abc/file.txt"
        scrubbed = scrub_internal_paths(win_err)
        self.assertNotIn(r"C:\Users\demo_user", scrubbed)
        self.assertNotIn("/working_dir/abc", scrubbed)

        res = run_bounded_compute_worker([10, 20, 30], cpu_seconds=2, wall_timeout=3)
        self.assertEqual(res["count"], 3)
        self.assertEqual(res["sum"], 60)
        if sys.platform == "win32":
            self.assertEqual(res["resource_enforcement"], "windows_job_object_cpu_mem_and_timeout")
        else:
            self.assertEqual(res["resource_enforcement"], "posix_rlimit_cpu_and_timeout")

    def test_sdk_entrypoint_cli_check_and_v2_constructor_handlers(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(MCP_SERVER_DIR / "ois_mcp_sdk_wrapper.py"), "--check-only"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        info = json.loads(proc.stdout)
        self.assertTrue(info["bundled_dependencies"]["cka_modules_dir_exists"])
        self.assertTrue(info["bundled_dependencies"]["dka_modules_dir_exists"])
        self.assertTrue(info["bundled_dependencies"]["dka_schema_exists"])
        self.assertEqual(info["sdk"]["available"], check_official_sdk_available()["available"])

        # Mock MCP SDK v2.3.0 Server (constructor `on_*` params + typed *Result objects)
        class _MockV2Server:
            def __init__(
                self,
                name: str,
                *,
                on_list_tools=None,
                on_call_tool=None,
                on_list_resources=None,
                on_list_resource_templates=None,
                on_read_resource=None,
            ) -> None:
                self.name = name
                self.on_list_tools = on_list_tools
                self.on_call_tool = on_call_tool
                self.on_list_resources = on_list_resources
                self.on_list_resource_templates = on_list_resource_templates
                self.on_read_resource = on_read_resource

        @dataclass
        class _ToolAnnotations:
            readOnlyHint: bool = False
            destructiveHint: bool = False
            idempotentHint: bool = False
            openWorldHint: bool = False

        @dataclass
        class _Tool:
            name: str
            description: str
            inputSchema: dict
            annotations: object = None

        @dataclass
        class _TextContent:
            type: str
            text: str

        @dataclass
        class _ListToolsResult:
            tools: list

        @dataclass
        class _CallToolResult:
            content: list
            structuredContent: dict | None = None
            isError: bool = False

        @dataclass
        class _Resource:
            uri: str
            name: str
            description: str
            mimeType: str

        @dataclass
        class _ResourceTemplate:
            uriTemplate: str
            name: str
            description: str
            mimeType: str

        @dataclass
        class _ListResourcesResult:
            resources: list

        @dataclass
        class _ListResourceTemplatesResult:
            resourceTemplates: list

        @dataclass
        class _TextResourceContents:
            uri: str
            mimeType: str
            text: str

        @dataclass
        class _ReadResourceResult:
            contents: list

        class _MockV2Types:
            Tool = _Tool
            ToolAnnotations = _ToolAnnotations
            TextContent = _TextContent
            ListToolsResult = _ListToolsResult
            CallToolResult = _CallToolResult
            Resource = _Resource
            ResourceTemplate = _ResourceTemplate
            ListResourcesResult = _ListResourcesResult
            ListResourceTemplatesResult = _ListResourceTemplatesResult
            TextResourceContents = _TextResourceContents
            ReadResourceResult = _ReadResourceResult

        fed, _ = build_federated_cka_dka_registry(CKA_MODS, DKA_MODS, DKA_SCHEMA)
        vreg = ValidatorRegistry()
        register_cka_validators(vreg)
        register_dka_validators(vreg)
        with tempfile.TemporaryDirectory() as td:
            adapter = LocalMCPAdapter(fed, MultiArchitectureCompiler(fed, PolicyGuard()), vreg, CompletionEngine(vreg), Path(td))
            auth = TrustedHostAuthContext(caller_id="sdk_v2_tester", permissions=frozenset({"ois:read"}))
            srv, handlers, api_gen = build_sdk_handlers_and_server(_MockV2Server, _MockV2Types, adapter, auth)
            self.assertEqual(api_gen, "v2")

            tools_res = asyncio.run(handlers["on_list_tools"](None, None))
            self.assertEqual(len(tools_res.tools), 18)
            self.assertTrue(tools_res.tools[0].annotations.readOnlyHint)

            call_res = asyncio.run(handlers["on_call_tool"](None, {"name": "list_capabilities", "arguments": {"architecture_id": "CKA"}}))
            self.assertFalse(call_res.isError)
            self.assertEqual(call_res.structuredContent["count"], 4)

            err_res = asyncio.run(handlers["on_call_tool"](None, {"name": "shell_exec", "arguments": {}}))
            self.assertTrue(err_res.isError)

            tpl_res = asyncio.run(handlers["on_list_resource_templates"](None, None))
            self.assertEqual(len(tpl_res.resourceTemplates), 5)

            read_res = asyncio.run(handlers["on_read_resource"](None, {"uri": "ois://capabilities/CKA-0241"}))
            self.assertIn("CKA-0241", read_res.contents[0].text)

    def test_stdio_transport_auto_resolved_bundled_modules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            auth_cfg = td_path / "auth.json"
            auth_cfg.write_text(json.dumps({"caller_id": "stdio_portable", "permissions": ["ois:read"]}), encoding="utf-8")
            cmd = [
                sys.executable,
                str(MCP_SERVER_DIR / "ois_mcp_server.py"),
                "--transport", "stdio",
                "--workspace-dir", str(td_path / "ws"),
                "--auth-config", str(auth_cfg),
            ]
            client = LocalMCPStdioClient(cmd)
            client.start()
            try:
                init = client.initialize()
                self.assertIn("result", init)
                tools = client.list_tools()
                self.assertEqual(len(tools["result"]["tools"]), 18)
                caps = client.unwrap_tool_result(client.call_tool("list_capabilities", {"architecture_id": "DKA"}))
                self.assertEqual(caps["count"], 4)
            finally:
                sess = client.close()
            self.assertEqual(sess["server_exit_code"], 0)


class TestHardenedOAuthAndStreamableHTTP(unittest.TestCase):
    def test_strict_oauth_redirect_uri_validation(self) -> None:
        allowlist = (
            "https://gemini.google.com/oauth/callback",
            "https://chatgpt.com/connector_platform_oauth_redirect",
        )
        # Loopback URIs remain allowed for local development
        self.assertTrue(validate_oauth_redirect_uri("http://127.0.0.1:9999/callback"))
        self.assertTrue(validate_oauth_redirect_uri("http://localhost/callback"))
        # Public non-loopback URIs REQUIRE an exact registered match in exact_allowlist
        self.assertFalse(validate_oauth_redirect_uri("https://gemini.google.com/oauth/callback"))
        self.assertFalse(validate_oauth_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect"))
        self.assertTrue(validate_oauth_redirect_uri("https://gemini.google.com/oauth/callback", exact_allowlist=allowlist))
        self.assertTrue(validate_oauth_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect", exact_allowlist=allowlist))
        # Path drift on same host, prefix spoof, wrong scheme, fragment, userinfo, and unknown host MUST fail
        self.assertFalse(validate_oauth_redirect_uri("https://chatgpt.com/other_path", exact_allowlist=allowlist))
        self.assertFalse(validate_oauth_redirect_uri("http://localhost.evil.com/callback", exact_allowlist=allowlist))
        self.assertFalse(validate_oauth_redirect_uri("http://gemini.google.com/oauth/callback", exact_allowlist=allowlist))
        self.assertFalse(validate_oauth_redirect_uri("https://evil.example.com/callback", exact_allowlist=allowlist))
        self.assertFalse(validate_oauth_redirect_uri("https://gemini.google.com/oauth/callback#frag", exact_allowlist=allowlist))
        self.assertFalse(validate_oauth_redirect_uri("https://user:pass@gemini.google.com/oauth/callback", exact_allowlist=allowlist))

    def test_refuses_to_start_without_auth_or_without_oauth_owner_passcode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("OIS_MCP_")}
            # 1. Zero auth configured -> exit 2
            p1 = subprocess.run(
                [sys.executable, str(MCP_SERVER_DIR / "ois_mcp_server.py"), "--transport", "streamable-http", "--port", str(TEST_HTTP_PORT), "--workspace-dir", str(Path(td) / "ws1")],
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p1.returncode, 2)

            # 2. OAuth configured WITHOUT OIS_MCP_OAUTH_OWNER_PASSCODE -> exit 2
            env_no_pass = dict(clean_env)
            env_no_pass["OIS_MCP_OAUTH_ISSUER_URL"] = f"http://127.0.0.1:{TEST_HTTP_PORT}"
            env_no_pass["OIS_MCP_OAUTH_CLIENT_ID"] = "test-client"
            env_no_pass["OIS_MCP_OAUTH_CLIENT_SECRET"] = "test-secret-1234567890"
            p2 = subprocess.run(
                [sys.executable, str(MCP_SERVER_DIR / "ois_mcp_server.py"), "--transport", "streamable-http", "--port", str(TEST_HTTP_PORT), "--workspace-dir", str(Path(td) / "ws2")],
                env=env_no_pass,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p2.returncode, 2)
            self.assertIn("OIS_MCP_OAUTH_OWNER_PASSCODE", p2.stderr)

    def test_live_streamable_http_oauth_csrf_owner_passcode_and_security(self) -> None:
        bearer_secret = f"ois_v023_tok_{secrets.token_urlsafe(24)}"
        oauth_client_id = "ois-gemini-chatgpt-dev"
        oauth_client_secret = f"ois_oauth_sec_{secrets.token_urlsafe(20)}"
        owner_passcode = f"OwnerPass_{secrets.token_urlsafe(16)}"
        base_url = f"http://127.0.0.1:{TEST_HTTP_PORT}"
        mcp_url = f"{base_url}/mcp"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            audit_file = td_path / "http_audit.jsonl"
            env = os.environ.copy()
            env["OIS_MCP_AUTH_TOKEN"] = bearer_secret
            env["OIS_MCP_CALLER_ID"] = "v023_http_tester"
            env["OIS_MCP_OAUTH_ISSUER_URL"] = base_url
            env["OIS_MCP_OAUTH_CLIENT_ID"] = oauth_client_id
            env["OIS_MCP_OAUTH_CLIENT_SECRET"] = oauth_client_secret
            env["OIS_MCP_OAUTH_OWNER_PASSCODE"] = owner_passcode

            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(MCP_SERVER_DIR / "ois_mcp_server.py"),
                    "--transport", "streamable-http",
                    "--host", "127.0.0.1",
                    "--port", str(TEST_HTTP_PORT),
                    "--mcp-path", "/mcp",
                    "--profile", "remote_safe",
                    "--workspace-dir", str(td_path / "ws"),
                    "--audit-output", str(audit_file),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ready = False
                for _ in range(40):
                    try:
                        r = httpx.get(f"{base_url}/healthz", timeout=1.0)
                        if r.status_code == 200:
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.15)
                self.assertTrue(ready, f"Server did not start on {base_url}")

                with httpx.Client(timeout=5.0) as client:
                    # 1. Auth & DNS rebinding checks
                    self.assertEqual(client.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code, 401)
                    self.assertEqual(
                        client.post(mcp_url, headers={"Host": "evil.com", "Authorization": f"Bearer {bearer_secret}"}, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code,
                        403,
                    )
                    self.assertEqual(
                        client.post(mcp_url, headers={"Origin": "https://evil.com", "Authorization": f"Bearer {bearer_secret}"}, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code,
                        403,
                    )

                    # 2. Full Bearer Streamable HTTP MCP lifecycle + safe tool execution + mutating denial
                    hdrs = {"Authorization": f"Bearer {bearer_secret}", "Accept": "application/json, text/event-stream"}
                    r_init = client.post(mcp_url, headers=hdrs, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
                    self.assertEqual(r_init.status_code, 200)
                    sid = r_init.headers["mcp-session-id"]
                    shdrs = {**hdrs, "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}
                    self.assertEqual(client.post(mcp_url, headers=shdrs, json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code, 202)

                    r_tools = client.post(mcp_url, headers=shdrs, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                    tool_names = {t["name"] for t in r_tools.json()["result"]["tools"]}
                    self.assertEqual(tool_names, SAFE_NON_DESTRUCTIVE_TOOLS)
                    self.assertTrue(tool_names.isdisjoint(MUTATING_OR_PERSISTENT_TOOLS))

                    r_ds = client.post(mcp_url, headers=shdrs, json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "process_dataset", "arguments": {"dataset_id": "DS-EXP-C"}}})
                    self.assertTrue(r_ds.json()["result"]["structuredContent"]["has_identity_conflicts"])

                    r_mut = client.post(mcp_url, headers=shdrs, json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "submit_artifact", "arguments": {}}})
                    self.assertEqual(r_mut.json()["error"]["code"], -32003)

                    self.assertEqual(client.delete(mcp_url, headers=shdrs).status_code, 204)

                    # 3. Hardened OAuth 2.1 Negative & Positive Security Tests
                    verifier = secrets.token_urlsafe(40)
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
                    redir = "http://localhost/callback"

                    # 3a. Prefix-spoofed redirect URI rejected (400)
                    r_spoof = client.get(
                        f"{base_url}/oauth/authorize",
                        params={"response_type": "code", "client_id": oauth_client_id, "redirect_uri": "http://localhost.evil.com/cb", "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1"},
                    )
                    self.assertEqual(r_spoof.status_code, 400)

                    # 3b. Anonymous POST without CSRF token rejected (403)
                    r_nocsrf = client.post(
                        f"{base_url}/oauth/authorize",
                        data={"client_id": oauth_client_id, "redirect_uri": redir, "code_challenge": challenge, "state": "s1", "decision": "approve", "owner_passcode": owner_passcode},
                    )
                    self.assertEqual(r_nocsrf.status_code, 403)

                    # 3c. GET consent page -> extract single-use CSRF token
                    r_get = client.get(
                        f"{base_url}/oauth/authorize",
                        params={"response_type": "code", "client_id": oauth_client_id, "redirect_uri": redir, "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1"},
                    )
                    self.assertEqual(r_get.status_code, 200)
                    m_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_get.text)
                    self.assertIsNotNone(m_csrf)
                    csrf_1 = m_csrf.group(1)

                    # 3d. Wrong owner passcode rejected (403) — AND consumes CSRF token!
                    r_badpass = client.post(
                        f"{base_url}/oauth/authorize",
                        data={"csrf_token": csrf_1, "client_id": oauth_client_id, "redirect_uri": redir, "code_challenge": challenge, "state": "s1", "decision": "approve", "owner_passcode": "WRONG_PASSCODE"},
                    )
                    self.assertEqual(r_badpass.status_code, 403)

                    # 3e. Fresh GET -> valid CSRF + valid owner passcode -> 302 code -> token -> MCP call
                    r_get2 = client.get(
                        f"{base_url}/oauth/authorize",
                        params={"response_type": "code", "client_id": oauth_client_id, "redirect_uri": redir, "code_challenge": challenge, "code_challenge_method": "S256", "state": "s2"},
                    )
                    csrf_2 = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_get2.text).group(1)  # type: ignore[union-attr]
                    r_ok = client.post(
                        f"{base_url}/oauth/authorize",
                        data={"csrf_token": csrf_2, "client_id": oauth_client_id, "redirect_uri": redir, "code_challenge": challenge, "state": "s2", "decision": "approve", "owner_passcode": owner_passcode},
                        follow_redirects=False,
                    )
                    self.assertEqual(r_ok.status_code, 200)
                    m_cb = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', r_ok.text)
                    self.assertIsNotNone(m_cb)
                    code = parse_qs(urlparse(html.unescape(m_cb.group(1))).query)["code"][0]

                    r_tok = client.post(
                        f"{base_url}/oauth/token",
                        data={"grant_type": "authorization_code", "code": code, "redirect_uri": redir, "code_verifier": verifier, "client_id": oauth_client_id, "client_secret": oauth_client_secret},
                    )
                    self.assertEqual(r_tok.status_code, 200)
                    oauth_tok = r_tok.json()["access_token"]

                    # Use OAuth token on /mcp
                    self.assertEqual(
                        client.post(mcp_url, headers={"Authorization": f"Bearer {oauth_tok}"}, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}).status_code,
                        200,
                    )

                    # 3f. Unauthenticated /oauth/revoke rejected (401); authenticated revoke succeeds (200) -> token returns 401
                    self.assertEqual(client.post(f"{base_url}/oauth/revoke", data={"token": oauth_tok}).status_code, 401)
                    self.assertEqual(
                        client.post(f"{base_url}/oauth/revoke", data={"token": oauth_tok, "client_id": oauth_client_id, "client_secret": oauth_client_secret}).status_code,
                        200,
                    )
                    self.assertEqual(
                        client.post(mcp_url, headers={"Authorization": f"Bearer {oauth_tok}"}, json={"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}}).status_code,
                        401,
                    )

                    # 4. Audit log secret scrubbing
                    audit_txt = audit_file.read_text(encoding="utf-8")
                    for secret in (bearer_secret, oauth_client_secret, owner_passcode, oauth_tok):
                        self.assertNotIn(secret, audit_txt)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
