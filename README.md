# ![MCP Security Gateway — Tool access and validation by ORGXDATA](docs/assets/mcp-gateway.svg)

**Let an AI client discover tools without giving it permission to run them all.** This Model Context Protocol (MCP) server checks each request against the caller’s permissions and validates the work that tools produce.

**Python 3.11+** · stdio and Streamable HTTP · Development reference · [MIT](LICENSE)

[Quick start](#quick-start) · [Read-only demo](#read-only-demo) · [Architecture](#architecture) · [Testing](#testing) · [Limits](#limits) · [Contributing](#contributing)

## Quick start

From the repository root, use an active virtual environment to install the [dependencies](requirements.txt) and check the SDK and sample paths.

```bash
python -m pip install -r requirements.txt
python mcp_server/ois_mcp_sdk_wrapper.py --check-only
```

Look for `sdk.available` set to `true`, `sdk.api_generation` set to `v2`, and all four entries under `bundled_dependencies` set to `true`. This checks the installation. The next example exercises the server.

## Read-only demo

Use the [read-only client configuration](fixtures/auth_readonly_client.json) to ask the server which capabilities are available. This session uses standard input and output, opens no listening port, and requires no external AI account.

<details>
<summary><strong>Run a complete local session in Bash</strong></summary>

The client initializes the session, confirms it is ready, then calls `list_capabilities`. The server exits when input ends.

```bash
python mcp_server/ois_mcp_server.py --transport stdio --auth-config fixtures/auth_readonly_client.json <<'JSON'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}
JSON
```

</details>

<details>
<summary><strong>Connect an existing MCP client</strong></summary>

Set the working directory to the repository root. Configure the client to launch your virtual environment’s Python interpreter with these arguments.

```json
[
  "mcp_server/ois_mcp_server.py",
  "--transport", "stdio",
  "--auth-config", "fixtures/auth_readonly_client.json"
]
```

Call `list_capabilities` with `{}`. The trusted host supplies the caller’s permissions from the configuration file.

</details>

The response contains **eight synthetic modules**. Four cover document design and evidence, and four cover data preparation and quality. Look for these fields in the second response under `result.structuredContent`.

```json
{
  "count": 8,
  "total_available": 8,
  "has_more": false
}
```

Try `{"limit": 2}` as the tool arguments. The first page returns two summaries and reports that more are available. [Inspect the sample modules](bundled_modules/PROVENANCE.json).

## Architecture

| Component | What it handles |
| --- | --- |
| [stdio server](mcp_server/ois_mcp_stdio_server.py) | Local sessions, protocol negotiation, and caller permissions supplied by the host. |
| [HTTP server](mcp_server/ois_mcp_http_server.py) | Authenticated sessions, OAuth consent, request limits, and the `remote_safe` tool allowlist. |
| [Tool adapter](src/ois_exec_core/mcp_adapter.py) | Tool arguments, permission checks, execution plans, and results. |
| [Validators](src/ois_exec_core/validator_registry.py) | Checks for deliverables such as CSV files and Markdown documents. |
| [Execution history](src/ois_exec_core/execution_history.py) | Artifact snapshots and the history of each execution. |
| [Compute broker](src/ois_exec_core/security_broker.py) | Platform-specific resource limits for local jobs. |

<details>
<summary><strong>Choose a transport</strong></summary>

Use `stdio` when the client launches a local process. For authenticated Streamable HTTP, use the [unified launcher](mcp_server/ois_mcp_server.py). It defaults to `127.0.0.1:8080/mcp` and requires authentication. The `remote_safe` profile limits available tools.

The [SDK wrapper](mcp_server/ois_mcp_sdk_wrapper.py) supports local SDK checks and stdio. It directs HTTP users to the unified launcher. Keep credentials outside version control and use synthetic data for evaluation.

</details>

## Testing

The YAML validation test needs PyYAML in addition to the runtime dependencies. From the repository root, run the following in Bash.

```bash
python -m pip install "PyYAML>=6"
PYTHONUTF8=1 PYTHONPATH="$PWD/src" python -m unittest discover -s tests -v
```

The local integration tests need loopback networking. On POSIX, the broker tests also require Unix domain sockets. If your environment uses a SOCKS proxy, install `socksio` for HTTPX.

For Windows, see the [PowerShell verification script](scripts/verify_windows_mcp.ps1) and [platform test notes](docs/V023_WINDOWS_AND_SECURITY_HARDENING_REPORT.md). Browser checks require Selenium and a compatible driver.

## Limits

This is a development reference for evaluating tool access and validation with synthetic modules and datasets. Resource controls differ by operating system. Windows uses Job Objects and a watchdog. POSIX uses CPU limits and timeouts. The local example exercises discovery only. It does not establish production isolation or validate a remote deployment.

[Tool manifest](schemas/mcp_tools_manifest_v021.json) · [Dataset registry](fixtures/registered_datasets.json) · [Demo modules](bundled_modules) · [Tests](tests)

## Contributing

**Fork it and make it your own.** Connect your favorite MCP client, write a validator, or build a new demo module. You’re welcome to take the project in a different direction, whether or not you send changes back.

**Looking for a first contribution?** Document how to list the eight sample modules from your MCP client using the read-only configuration.

If you’d like to share your work, [open an issue](https://github.com/orgxdata/mcp-security-gateway/issues) or send a pull request. Documentation fixes, questions, and examples are welcome too.

[Fork this repository](https://github.com/orgxdata/mcp-security-gateway/fork) · [Contribution guide](CONTRIBUTING.md) · [Pull requests](https://github.com/orgxdata/mcp-security-gateway/pulls)

[MIT License](LICENSE) © 2026 Nickolas Susco II
