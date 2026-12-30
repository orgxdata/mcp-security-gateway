# Hardened MCP Server — Windows Compatibility, SDK v2.3.0 & OAuth Hardening Report

- **Version:** `0.2.3-remote-dev` (Public Open-Source Sanitized Release) | **Target Host:** Windows PowerShell 5.1, Python 3.11.9, Official MCP SDK v2.3.0 (plus cross-platform POSIX support).
- **Exposure Status:** Localhost-only default (`127.0.0.1`); zero public tunnels or cloud resources activated by default.

## 1. Full Windows Compatibility Audit & Fixes
| Area | Defect Found in v0.2.2 | Fix Implemented in v0.2.3 |
| --- | --- | --- |
| POSIX `resource` import | `security_broker.py` ran unconditional `import resource` -> `ModuleNotFoundError` on Windows | Guarded POSIX import; implemented cross-platform `run_bounded_compute_worker()` using `resource.setrlimit(RLIMIT_CPU)` on POSIX and **Win32 Job Objects** (`CreateJobObjectW` + `SetInformationJobObject` enforcing 2s CPU, 128 MiB memory, `KILL_ON_JOB_CLOSE`, `CREATE_SUSPENDED` + `NtResumeProcess`) + 3s wall timeout on Windows. Fails closed if Job Object enforcement fails — limits are NEVER silently disabled. |
| Minimal child `env` | `env={"PATH": ...}` omitted `SYSTEMROOT`/`COMSPEC` required by Python on Windows | `_minimal_subprocess_env()` preserves minimal `SYSTEMROOT`, `COMSPEC`, `PATH`, `TEMP`, `TMP`, `PYTHONUTF8=1` on Windows (`os.name == "nt"`). |
| `AF_UNIX` & `os.chmod` | Unconditional `os.chmod(0o600)` and unguarded `AF_UNIX` | Guards `hasattr(socket, "AF_UNIX")` and skips POSIX `os.chmod` on `nt`. |
| Windows path jail & scrubbing | `identifiers.py` compared case-sensitively and only redacted POSIX paths | Uses `os.path.normcase()` for Windows drive-letter casing, blocks `C:` drive prefixes in relative paths, and scrubs `[A-Za-z]:\...` Windows paths in `scrub_internal_paths()`. |
| PowerShell 5.1 stdio encoding | `sys.stdin`/`sys.stdout` can default to `cp1252` + `\r\n` on Windows | `ois_mcp_stdio_server.py` explicitly calls `reconfigure(encoding="utf-8")` and `newline="\n"`. |
| Hardcoded Linux paths & `SIGTERM` | `test_remote_mcp_dev.py` & `registered_datasets.json` used `/working_dir/...` and `signal.SIGTERM` | Converted to `REPO_ROOT`-relative bundled paths and `proc.terminate()`. |

## 2. Official MCP Python SDK v2.3.0 Compatibility (`mcp_server/ois_mcp_sdk_wrapper.py`)
Per the official [MCP Python SDK v1-to-v2 Migration Guide](https://py.sdk.modelcontextprotocol.io/migration/), `mcp>=2.0.0` (including `2.3.0`) introduced breaking changes:
- Lowlevel `Server` replaced `@server.list_tools()` / `@server.call_tool()` decorators with constructor parameters (`on_list_tools`, `on_call_tool`, `on_list_resources`, `on_list_resource_templates`, `on_read_resource`).
- Bare-list return wrapping was removed; handlers must return typed `types.ListToolsResult`, `types.CallToolResult(..., structuredContent=..., isError=...)`, `types.ListResourcesResult`, `types.ListResourceTemplatesResult`, and `types.ReadResourceResult`.
- `FastMCP` was renamed to `MCPServer` (`mcp.server.mcpserver`).

`ois_mcp_sdk_wrapper.py` now inspects `Server.__init__` dynamically via `build_sdk_handlers_and_server()`, natively supporting **MCP SDK v2.3.0** (`on_*` params + typed `*Result` returns) while remaining backward-compatible with v1.x.

## 3. Self-Contained Synthetic Demo Capability Modules
Proprietary domain capability modules and datasets from private internal pilots are excluded from this public repository and replaced with clean, generic synthetic demonstration modules with SHA-256 integrity records in `bundled_modules/PROVENANCE.json`:
- `bundled_modules/demo_cka/modules/` — 4 synthetic demo specification/accessibility modules
- `bundled_modules/demo_dka/modules/` — 4 synthetic demo schema/data-quality modules
- `bundled_modules/demo_dka/schemas/dka_module.schema.json` — JSON Schema Draft 2020-12 frontmatter schema
- `fixtures/registered_datasets.json` — portable relative paths to synthetic CSV fixtures resolved against repository root

All three entry points (`ois_mcp_server.py`, `ois_mcp_stdio_server.py`, `ois_mcp_sdk_wrapper.py`) AND `scripts/start_ois_mcp_server.ps1` auto-resolve these paths automatically.

## 4. OAuth 2.1 Security Audit & Hardening (Before Public Exposure)
Three critical OAuth vulnerabilities found in v0.2.2 were repaired in `mcp_server/ois_mcp_http_server.py`:
1. **Unauthorized Consent Approval & Missing CSRF Protection (FIXED):** `POST /oauth/authorize` now requires BOTH a single-use `csrf_token` (bound to `client_id`, `redirect_uri`, `code_challenge`, `state`) AND an owner-configured `OIS_MCP_OAUTH_OWNER_PASSCODE` (>=12 chars, verified via constant-time SHA-256). Startup fails closed (`exit 2`) if OAuth is enabled without `OIS_MCP_OAUTH_OWNER_PASSCODE`.
2. **Redirect URI Prefix-Spoof Vulnerability (FIXED):** Replaced `startswith()` with strict `urllib.parse.urlparse()` validation (`validate_oauth_redirect_uri()`), rejecting fragments, userinfo, `..`, and prefix spoofs (`http://localhost.evil.com/cb`). Allows exact configured URIs, loopback (`127.0.0.1`/`localhost`), or HTTPS exact hostnames for both **Gemini** (`gemini.google.com`, `developers.google.com`, `vertexaisearch.cloud.google.com`) and **ChatGPT** (`chatgpt.com`, `chat.openai.com`).
3. **Unauthenticated `/oauth/revoke` & Loose PKCE Verifier (FIXED):** `/oauth/revoke` now requires valid `client_id` + `client_secret` (RFC 7009) and only revokes tokens issued to that client; PKCE `code_verifier` and `code_challenge` enforce RFC 7636 length/character regexes (`43..128` chars).

## 5. Verification Coverage
Run the full automated regression suite locally (see `README.md`) or run `.\scripts\verify_windows_mcp.ps1` on Windows PowerShell 5.1 to verify:
1. Real `mcp==2.3.0` import & API detection via `python mcp_server\ois_mcp_sdk_wrapper.py --check-only`.
2. Real **Win32 Job Object** CPU/memory/I/O enforcement inside `run_bounded_compute_worker()` (`resource_enforcement == "windows_job_object_cpu_mem_and_timeout"`).
3. Windows PowerShell 5.1 UTF-8 stdio framing & live loopback Streamable HTTP on `127.0.0.1`.
4. Full OAuth 2.1 CSRF, owner-passcode lockout, PKCE S256, RFC 8707/9207/7009, Host/Origin, three-origin separation, and security regression tests.
