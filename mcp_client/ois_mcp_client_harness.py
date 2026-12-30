#!/usr/bin/env python3
"""
OIS PLATFORM — Genuine Local MCP Stdio Client Test Harness (v0.2.1).

Spawns `ois_mcp_stdio_server.py` as a genuine separate OS subprocess and communicates
exclusively over OS stdio pipes (`stdin`/`stdout`) using newline-delimited JSON-RPC 2.0.
Captures:
  - Client & Server versions and negotiated protocolVersion
  - Complete initialization handshake & capability declarations
  - Every raw JSON-RPC 2.0 request and response
  - Exact UTF-8 wire payload sizes (request_bytes, response_bytes)
  - Per-call latency (elapsed_ms)
  - Structured errors and execution IDs
  - Server stderr diagnostics & clean exit code
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


CLIENT_NAME = "ois-local-mcp-test-client"
CLIENT_VERSION = "0.2.1-harness"


class LocalMCPStdioClient:
    """Subprocess MCP stdio client capturing full raw protocol transcripts and metrics."""

    def __init__(
        self,
        server_cmd: list[str],
        protocol_version: str = "2025-11-25",
        timeout_seconds: float = 15.0,
    ):
        self.server_cmd = list(server_cmd)
        self.protocol_version = protocol_version
        self.timeout_seconds = timeout_seconds
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 1
        self.transcript: list[dict[str, Any]] = []
        self.server_info: dict[str, Any] = {}
        self.negotiated_protocol_version: str | None = None
        self.server_capabilities: dict[str, Any] = {}
        self.stderr_log: str = ""
        self.exit_code: int | None = None
        self.started_at: str | None = None
        self.closed_at: str | None = None

    def start(self) -> None:
        self.started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._proc = subprocess.Popen(
            self.server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def _send_raw_line(self, raw_line: str, expect_response: bool = True, label: str = "") -> dict[str, Any] | None:
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        req_bytes = len((raw_line + "\n").encode("utf-8"))
        t0 = time.perf_counter()
        self._proc.stdin.write(raw_line + "\n")
        self._proc.stdin.flush()

        resp_obj: dict[str, Any] | None = None
        resp_bytes = 0
        if expect_response:
            resp_line = self._proc.stdout.readline()
            if not resp_line:
                raise RuntimeError("MCP server closed stdout unexpectedly before responding.")
            resp_bytes = len(resp_line.encode("utf-8"))
            resp_obj = json.loads(resp_line)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        try:
            req_parsed: Any = json.loads(raw_line)
        except json.JSONDecodeError:
            req_parsed = raw_line

        self.transcript.append({
            "seq": len(self.transcript) + 1,
            "label": label,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "request_bytes": req_bytes,
            "response_bytes": resp_bytes,
            "elapsed_ms": elapsed_ms,
            "request": req_parsed,
            "response": resp_obj,
        })
        return resp_obj

    def request(self, method: str, params: dict[str, Any] | None = None, label: str = "") -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        envelope: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            envelope["params"] = params
        resp = self._send_raw_line(json.dumps(envelope, sort_keys=True), expect_response=True, label=label or method)
        assert resp is not None
        return resp

    def notify(self, method: str, params: dict[str, Any] | None = None, label: str = "") -> None:
        envelope: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            envelope["params"] = params
        self._send_raw_line(json.dumps(envelope, sort_keys=True), expect_response=False, label=label or method)

    def send_malformed_json(self, raw_text: str, label: str = "malformed_json") -> dict[str, Any]:
        resp = self._send_raw_line(raw_text, expect_response=True, label=label)
        assert resp is not None
        return resp

    def initialize(self) -> dict[str, Any]:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": self.protocol_version,
                "capabilities": {"roots": {"listChanged": False}},
                "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
            },
            label="initialize",
        )
        if "result" in resp:
            self.negotiated_protocol_version = resp["result"].get("protocolVersion")
            self.server_info = resp["result"].get("serverInfo", {})
            self.server_capabilities = resp["result"].get("capabilities", {})
            self.notify("notifications/initialized", {}, label="notifications/initialized")
        return resp

    def ping(self) -> dict[str, Any]:
        return self.request("ping", {}, label="ping")

    def list_tools(self) -> dict[str, Any]:
        return self.request("tools/list", {}, label="tools/list")

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None, label: str = "") -> dict[str, Any]:
        return self.request(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            label=label or f"tools/call:{name}",
        )

    def list_resources(self) -> dict[str, Any]:
        return self.request("resources/list", {}, label="resources/list")

    def list_resource_templates(self) -> dict[str, Any]:
        return self.request("resources/templates/list", {}, label="resources/templates/list")

    def read_resource(self, uri: str, label: str = "") -> dict[str, Any]:
        return self.request("resources/read", {"uri": uri}, label=label or f"resources/read:{uri}")

    @staticmethod
    def unwrap_tool_result(resp: dict[str, Any]) -> dict[str, Any]:
        if "error" in resp:
            raise RuntimeError(f"MCP error [{resp['error']['code']}]: {resp['error']['message']}")
        return resp["result"]["structuredContent"]

    def close(self) -> dict[str, Any]:
        if self._proc is not None:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
            try:
                self._proc.wait(timeout=self.timeout_seconds)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
            stderr_data = self._proc.stderr.read() if self._proc.stderr else ""
            if self._proc.stdout and not self._proc.stdout.closed:
                self._proc.stdout.close()
            if self._proc.stderr and not self._proc.stderr.closed:
                self._proc.stderr.close()
            self.stderr_log = stderr_data or ""
            self.exit_code = self._proc.returncode
            self._proc = None
        self.closed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.build_session_record()

    def build_session_record(self) -> dict[str, Any]:
        total_req_bytes = sum(t["request_bytes"] for t in self.transcript)
        total_resp_bytes = sum(t["response_bytes"] for t in self.transcript)
        total_ms = round(sum(t["elapsed_ms"] for t in self.transcript), 3)
        return {
            "session_type": "LOCAL_MCP_CLIENT_DRIVEN_STDIO_PROTOCOL_TEST",
            "live_gemini_ui_connected": False,
            "model_driven_invocation": False,
            "client_info": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
            "server_info": self.server_info,
            "negotiated_protocol_version": self.negotiated_protocol_version,
            "server_capabilities": self.server_capabilities,
            "started_at": self.started_at,
            "closed_at": self.closed_at,
            "server_exit_code": self.exit_code,
            "message_count": len(self.transcript),
            "total_request_bytes": total_req_bytes,
            "total_response_bytes": total_resp_bytes,
            "total_wire_bytes": total_req_bytes + total_resp_bytes,
            "total_elapsed_ms": total_ms,
            "server_stderr": self.stderr_log.splitlines(),
            "transcript": self.transcript,
        }
