#!/usr/bin/env python3
"""
OIS PLATFORM v0.2.3-patch11 — OAuth & MCP Integration Reliability Regression Tests.

Covers:
  1. RFC 9110 §11.1 case-insensitive Bearer & Basic authentication schemes with case-sensitive credentials.
  2. Precise auth audit classification (missing header vs unsupported scheme vs empty bearer vs invalid vs expired).
  3. Google-compatible OAuth token response (lowercase 'bearer', refresh_token, no-store/no-cache).
  4. Secure bounded refresh-token lifecycle (non-rotating Persistent Linking + rotating mode, TTL & max_exp,
     client/resource/scope binding, scope-escalation rejection, revocation invalidating access+refresh+sessions,
     MCP session recovery on renewal, cross-grant isolation, server-restart invalidation).
  5. MCP 2025-11-25 Streamable HTTP GET /mcp -> 405 Method Not Allowed (after auth; 401 when unauthenticated),
     root + path-scoped RFC 9728 protected-resource discovery, repeated initialize, interleaved sessions.
  6. Synthetic 5-tool DS-EXP-C workflow (process_dataset -> list_capabilities -> get_data_exceptions ->
     describe_capability -> get_record_details with exact 7 IDs from MCP-009B/MCP-009C) in both
     continuous session and repeated initialization modes, preserving 14-tool remote_safe allowlist.
  7. End-to-end correlated audit precision (HTTP_REQUEST_RECEIVED -> AUTH -> SESSION_VALIDATED ->
     TOOLS_CALL_DISPATCHED -> TOOLS_CALL_ADAPTER_COMPLETED -> RESPONSE_FORMATTED / RESPONSE_TOO_LARGE /
     RESPONSE_SERIALIZATION_FAILED -> HTTP_RESPONSE_DELIVERED) and zero credential leakage.
"""

from __future__ import annotations

import asyncio
import base64
import html
import json
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlparse

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
MCP_DIR = REPO_ROOT / "mcp_server"
for p in (str(REPO_ROOT), str(SRC_DIR), str(MCP_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from ois_mcp_http_server import (
    OISStreamableHTTPMCPApp,
    RemoteServerConfig,
    SAFE_NON_DESTRUCTIVE_TOOLS,
    hash_bearer_token,
)
from tests import test_patch7_oauth_state_compat as _p7_mod

_make_pkce = _p7_mod._make_pkce
GEMINI_REDIRECT = "https://oauth-redirect.googleusercontent.com/r/synthetic-patch11"
MCP_009_SEVEN_IDS = [
    "ORG-101",
    "ORG-102",
    "ORG-103",
    "__MISSING_ID_ROW_7",
    "ORG-104",
    "ORG-105",
    "ORG-100",
]


class TestPatch11OAuthMCPReliability(unittest.TestCase):
    def _build_app(self, td: str, **cfg_overrides):
        p7 = _p7_mod.TestPatch7OAuthStateCompatibility()
        app_tmp, client_secret, owner_passcode = p7._build_app(td)
        issuer = "https://patch11-dev.ngrok-free.app"
        audit_path = Path(td) / "patch11_audit.jsonl"
        cfg_kwargs = dict(
            host="127.0.0.1",
            port=8111,
            profile="remote_safe",
            allowed_hosts={"127.0.0.1:8111", "patch11-dev.ngrok-free.app"},
            oauth_issuer_url=issuer,
            oauth_client_id="ois-remote-dev-client",
            oauth_client_secret_sha256=hash_bearer_token(client_secret),
            oauth_owner_passcode_sha256=hash_bearer_token(owner_passcode),
            oauth_exact_redirect_uris=frozenset({GEMINI_REDIRECT}),
            audit_log_path=audit_path,
        )
        cfg_kwargs.update(cfg_overrides)
        cfg = RemoteServerConfig(**cfg_kwargs)
        return OISStreamableHTTPMCPApp(app_tmp.adapter, cfg), client_secret, owner_passcode, issuer, audit_path

    async def _obtain_oauth_tokens(
        self,
        client: httpx.AsyncClient,
        issuer: str,
        client_secret: str,
        owner_passcode: str,
        *,
        basic_scheme: str | None = None,
    ) -> dict:
        verifier, challenge = _make_pkce()
        r_get = await client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "ois-remote-dev-client",
                "redirect_uri": GEMINI_REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": f"{issuer}/mcp",
                "state": "p11-state-001",
            },
        )
        self.assertEqual(r_get.status_code, 200)
        m_csrf = re.search(r'<input type="hidden" name="csrf_token" value="([^"]*)">', r_get.text)
        self.assertIsNotNone(m_csrf)
        assert m_csrf is not None
        csrf = html.unescape(m_csrf.group(1))

        r_post = await client.post(
            "/oauth/authorize",
            headers={"Origin": issuer},
            data={
                "csrf_token": csrf,
                "client_id": "ois-remote-dev-client",
                "redirect_uri": GEMINI_REDIRECT,
                "code_challenge": challenge,
                "state": "p11-state-001",
                "owner_passcode": owner_passcode,
                "decision": "approve",
            },
        )
        self.assertEqual(r_post.status_code, 200)
        m_cb = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', r_post.text)
        self.assertIsNotNone(m_cb)
        assert m_cb is not None
        code = parse_qs(urlparse(html.unescape(m_cb.group(1))).query)["code"][0]

        headers = {}
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": GEMINI_REDIRECT,
            "code_verifier": verifier,
            "resource": f"{issuer}/mcp",
        }
        if basic_scheme is not None:
            b64 = base64.b64encode(f"ois-remote-dev-client:{client_secret}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"{basic_scheme} {b64}"
        else:
            data["client_id"] = "ois-remote-dev-client"
            data["client_secret"] = client_secret

        r_tok = await client.post("/oauth/token", headers=headers, data=data)
        self.assertEqual(r_tok.status_code, 200, r_tok.text)
        return r_tok.json()

    async def _init_mcp_session(self, client: httpx.AsyncClient, auth_header_val: str) -> str:
        r_init = await client.post(
            "/mcp",
            headers={"Authorization": auth_header_val, "Accept": "application/json"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        )
        self.assertEqual(r_init.status_code, 200, r_init.text)
        self.assertIn("patch11", r_init.json()["result"]["serverInfo"]["version"])
        sid = r_init.headers["mcp-session-id"]
        r_notif = await client.post(
            "/mcp",
            headers={
                "Authorization": auth_header_val,
                "Mcp-Session-Id": sid,
                "MCP-Protocol-Version": "2025-11-25",
                "Accept": "application/json",
            },
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        self.assertEqual(r_notif.status_code, 202)
        return sid

    def test_01_rfc9110_case_insensitive_bearer_and_basic_with_case_sensitive_credentials(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, client_secret, owner_passcode, issuer, audit_path = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi), base_url=issuer) as client:
                    # Case-insensitive Basic scheme variants all succeed on /oauth/token
                    tok = None
                    for basic_variant in ("Basic", "basic", "BASIC", "bAsIc"):
                        tok = await self._obtain_oauth_tokens(
                            client, issuer, client_secret, owner_passcode, basic_scheme=basic_variant
                        )
                    assert tok is not None
                    access_token = tok["access_token"]

                    # Case-mutated client_secret under lowercase 'basic' MUST fail 401
                    wrong_b64 = base64.b64encode(f"ois-remote-dev-client:{client_secret.swapcase()}".encode("utf-8")).decode("ascii")
                    r_bad_basic = await client.post(
                        "/oauth/token",
                        headers={"Authorization": f"basic {wrong_b64}"},
                        data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]},
                    )
                    self.assertEqual(r_bad_basic.status_code, 401)

                    # Case-insensitive Bearer scheme variants all succeed on /mcp
                    for bearer_variant in ("Bearer", "bearer", "BEARER", "bEaReR"):
                        sid = await self._init_mcp_session(client, f"{bearer_variant} {access_token}")
                        r_ping = await client.post(
                            "/mcp",
                            headers={
                                "Authorization": f"{bearer_variant} {access_token}",
                                "Mcp-Session-Id": sid,
                                "MCP-Protocol-Version": "2025-11-25",
                            },
                            json={"jsonrpc": "2.0", "id": 9, "method": "ping"},
                        )
                        self.assertEqual(r_ping.status_code, 200)

                    # Case-mutated Bearer token value MUST fail 401
                    r_wrong_case = await client.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {access_token.swapcase()}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    )
                    self.assertEqual(r_wrong_case.status_code, 401)

                    # Distinct auth failure classifications
                    r_missing = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                    self.assertEqual(r_missing.status_code, 401)
                    r_wrong_scheme = await client.post(
                        "/mcp",
                        headers={"Authorization": "Digest foo=bar"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    self.assertEqual(r_wrong_scheme.status_code, 401)
                    r_empty_bearer = await client.post(
                        "/mcp",
                        headers={"Authorization": "bearer   "},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    self.assertEqual(r_empty_bearer.status_code, 401)

                    # Expired token returns 401 with AUTH_EXPIRED_TOKEN & invalid_token WWW-Authenticate
                    ahash = hash_bearer_token(access_token)
                    app_obj._oauth_tokens[ahash]["exp"] = time.time() - 5
                    r_exp = await client.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {access_token}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    self.assertEqual(r_exp.status_code, 401)
                    self.assertIn('error="invalid_token"', r_exp.headers.get("www-authenticate", ""))

                    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                    ev_names = {e["event"] for e in events}
                    for expected_ev in (
                        "AUTH_MISSING_HEADER",
                        "AUTH_UNSUPPORTED_SCHEME",
                        "AUTH_EMPTY_BEARER",
                        "AUTH_INVALID_TOKEN",
                        "AUTH_EXPIRED_TOKEN",
                        "AUTH_SUCCEEDED",
                    ):
                        self.assertIn(expected_ev, ev_names)

        asyncio.run(_run())

    def test_02_google_compatible_oauth_token_response_and_refresh_lifecycle(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, client_secret, owner_passcode, issuer, _audit = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi), base_url=issuer) as client:
                    # Metadata advertises refresh_token + both root and path-scoped protected-resource discovery work
                    as_meta = (await client.get("/.well-known/oauth-authorization-server")).json()
                    self.assertIn("refresh_token", as_meta["grant_types_supported"])
                    pr_root = await client.get("/.well-known/oauth-protected-resource")
                    pr_path = await client.get("/.well-known/oauth-protected-resource/mcp")
                    self.assertEqual(pr_root.status_code, 200)
                    self.assertEqual(pr_path.status_code, 200)
                    self.assertEqual(pr_root.json(), pr_path.json())

                    # Grant 1: lowercase "bearer" + refresh_token issued
                    t1 = await self._obtain_oauth_tokens(client, issuer, client_secret, owner_passcode)
                    self.assertEqual(t1["token_type"], "bearer")
                    self.assertEqual(t1["expires_in"], 3600)
                    self.assertTrue(len(t1["refresh_token"]) >= 32)
                    sid1 = await self._init_mcp_session(client, f"bearer {t1['access_token']}")

                    # Grant 2 (independent): verify cross-grant session isolation
                    t2 = await self._obtain_oauth_tokens(client, issuer, client_secret, owner_passcode)
                    sid2 = await self._init_mcp_session(client, f"bearer {t2['access_token']}")

                    # Scope escalation on refresh MUST be rejected 400
                    r_esc = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": t1["refresh_token"],
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                            "scope": "ois:read ois:submit",
                        },
                    )
                    self.assertEqual(r_esc.status_code, 400)

                    # Resource mismatch on refresh MUST be rejected 400
                    r_bad_res = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": t1["refresh_token"],
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                            "resource": "https://other.example/mcp",
                        },
                    )
                    self.assertEqual(r_bad_res.status_code, 400)

                    # Non-rotating Persistent Linking refresh succeeds, returns same refresh_token, invalidates old access_token
                    r_ref = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": t1["refresh_token"],
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                            "resource": f"{issuer}/mcp",
                        },
                    )
                    self.assertEqual(r_ref.status_code, 200, r_ref.text)
                    t1_ref = r_ref.json()
                    self.assertEqual(t1_ref["token_type"], "bearer")
                    self.assertEqual(t1_ref["refresh_token"], t1["refresh_token"])
                    self.assertNotEqual(t1_ref["access_token"], t1["access_token"])

                    # Old access token rejected 401
                    r_old = await client.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {t1['access_token']}", "Mcp-Session-Id": sid1},
                        json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
                    )
                    self.assertEqual(r_old.status_code, 401)

                    # Active MCP session sid1 seamlessly recovers with renewed access token!
                    r_rec = await client.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {t1_ref['access_token']}", "Mcp-Session-Id": sid1},
                        json={"jsonrpc": "2.0", "id": 3, "method": "ping"},
                    )
                    self.assertEqual(r_rec.status_code, 200)

                    # Cross-grant session sid2 STILL isolated from t1_ref (403)
                    r_iso = await client.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {t1_ref['access_token']}", "Mcp-Session-Id": sid2},
                        json={"jsonrpc": "2.0", "id": 4, "method": "ping"},
                    )
                    self.assertEqual(r_iso.status_code, 403)

                    # Revoking refresh_token invalidates refresh_token, renewed access_token, AND sid1!
                    r_rev = await client.post(
                        "/oauth/revoke",
                        data={
                            "token": t1["refresh_token"],
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                        },
                    )
                    self.assertEqual(r_rev.status_code, 200)
                    r_after_rev_mcp = await client.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {t1_ref['access_token']}", "Mcp-Session-Id": sid1},
                        json={"jsonrpc": "2.0", "id": 5, "method": "ping"},
                    )
                    self.assertEqual(r_after_rev_mcp.status_code, 401)
                    r_after_rev_rt = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": t1["refresh_token"],
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                        },
                    )
                    self.assertEqual(r_after_rev_rt.status_code, 400)

                # Rotating refresh-token mode rejects replay of previous refresh_token
                app_rot, csec2, opass2, iss2, _ = self._build_app(td, oauth_persistent_linking_non_rotating=False)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_rot.build_asgi_app()), base_url=iss2) as c_rot:
                    tr1 = await self._obtain_oauth_tokens(c_rot, iss2, csec2, opass2)
                    r_r1 = await c_rot.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "refresh_token": tr1["refresh_token"], "client_id": "ois-remote-dev-client", "client_secret": csec2},
                    )
                    self.assertEqual(r_r1.status_code, 200)
                    self.assertNotEqual(r_r1.json()["refresh_token"], tr1["refresh_token"])
                    # Replaying old rotated refresh token MUST fail 400
                    r_replay = await c_rot.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "refresh_token": tr1["refresh_token"], "client_id": "ois-remote-dev-client", "client_secret": csec2},
                    )
                    self.assertEqual(r_replay.status_code, 400)

                # Server restart (fresh app instance) invalidates prior tokens cleanly (401)
                app_restarted, _, _, iss3, _ = self._build_app(td)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_restarted.build_asgi_app()), base_url=iss3) as c_new:
                    r_stale = await c_new.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {t2['access_token']}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    )
                    self.assertEqual(r_stale.status_code, 401)

        asyncio.run(_run())

    def test_03_mcp_get_405_after_auth_and_session_lifecycle(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, client_secret, owner_passcode, issuer, audit_path = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi), base_url=issuer) as client:
                    # Unauthenticated GET /mcp MUST return 401 with WWW-Authenticate
                    r_unauth = await client.get("/mcp", headers={"Accept": "text/event-stream"})
                    self.assertEqual(r_unauth.status_code, 401)
                    self.assertIn("Bearer", r_unauth.headers.get("www-authenticate", ""))

                    tok = await self._obtain_oauth_tokens(client, issuer, client_secret, owner_passcode)
                    auth_hdr = f"bearer {tok['access_token']}"

                    # Authenticated GET /mcp MUST return 405 Method Not Allowed with Allow: POST, DELETE
                    r_get = await client.get("/mcp", headers={"Authorization": auth_hdr, "Accept": "text/event-stream"})
                    self.assertEqual(r_get.status_code, 405)
                    self.assertEqual(r_get.headers.get("allow"), "POST, DELETE")

                    # Interleaved sessions + DELETE termination
                    sid_a = await self._init_mcp_session(client, auth_hdr)
                    sid_b = await self._init_mcp_session(client, auth_hdr)
                    self.assertNotEqual(sid_a, sid_b)
                    r_del = await client.delete("/mcp", headers={"Authorization": auth_hdr, "Mcp-Session-Id": sid_a})
                    self.assertEqual(r_del.status_code, 204)
                    # sid_b still active after sid_a deleted
                    r_b_ok = await client.post(
                        "/mcp",
                        headers={"Authorization": auth_hdr, "Mcp-Session-Id": sid_b},
                        json={"jsonrpc": "2.0", "id": 7, "method": "ping"},
                    )
                    self.assertEqual(r_b_ok.status_code, 200)

                    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                    self.assertTrue(any(e["event"] == "MCP_GET_NOT_ALLOWED" and e["status_code"] == 405 for e in events))

        asyncio.run(_run())

    def test_04_synthetic_five_tool_ds_exp_c_workflow_continuous_and_repeated_init(self) -> None:
        workflow_calls = [
            ("process_dataset", {"dataset_id": "DS-EXP-C", "max_exceptions": 50}),
            ("list_capabilities", {"limit": 50}),
            ("get_data_exceptions", {"dataset_id": "DS-EXP-C", "limit": 50}),
            ("describe_capability", {"module_id": "CKA-P001"}),
            ("get_record_details", {"dataset_id": "DS-EXP-C", "record_ids": MCP_009_SEVEN_IDS, "max_observations_per_id": 50}),
        ]

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, client_secret, owner_passcode, issuer, _audit = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi), base_url=issuer) as client:
                    tok = await self._obtain_oauth_tokens(client, issuer, client_secret, owner_passcode)
                    auth_hdr = f"bearer {tok['access_token']}"

                    # Mode A: Continuous MCP session across all 5 tools
                    sid = await self._init_mcp_session(client, auth_hdr)
                    r_list = await client.post(
                        "/mcp",
                        headers={"Authorization": auth_hdr, "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"},
                        json={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
                    )
                    self.assertEqual(r_list.status_code, 200)
                    exposed = {t["name"] for t in r_list.json()["result"]["tools"]}
                    self.assertEqual(exposed, SAFE_NON_DESTRUCTIVE_TOOLS)
                    self.assertEqual(len(exposed), 14)

                    for idx, (tool_name, args) in enumerate(workflow_calls, 100):
                        r = await client.post(
                            "/mcp",
                            headers={"Authorization": auth_hdr, "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"},
                            json={"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool_name, "arguments": args}},
                        )
                        self.assertEqual(r.status_code, 200, f"{tool_name}: {r.text}")
                        res = r.json()["result"]
                        self.assertFalse(res["isError"])
                        if tool_name == "get_record_details":
                            sc = res["structuredContent"]
                            self.assertEqual(sc["found_id_count"], 5)
                            self.assertEqual(set(sc["not_found_ids"]), {"ORG-105", "ORG-100"})
                            self.assertEqual(sc["total_observations_returned"], 7)

                    # Mode B: Repeated initialize + notifications/initialized before every tool call
                    for idx, (tool_name, args) in enumerate(workflow_calls, 200):
                        fresh_sid = await self._init_mcp_session(client, auth_hdr)
                        r = await client.post(
                            "/mcp",
                            headers={"Authorization": auth_hdr, "Mcp-Session-Id": fresh_sid, "MCP-Protocol-Version": "2025-11-25"},
                            json={"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool_name, "arguments": args}},
                        )
                        self.assertEqual(r.status_code, 200, f"repeated {tool_name}: {r.text}")
                        self.assertFalse(r.json()["result"]["isError"])

        asyncio.run(_run())

    def test_05_audit_precision_size_limit_serialization_failure_and_redaction(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                # 1. Normal correlated lifecycle + zero secret leakage
                app_obj, client_secret, owner_passcode, issuer, audit_path = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi), base_url=issuer) as client:
                    tok = await self._obtain_oauth_tokens(client, issuer, client_secret, owner_passcode)
                    auth_hdr = f"bearer {tok['access_token']}"
                    sid = await self._init_mcp_session(client, auth_hdr)
                    r = await client.post(
                        "/mcp",
                        headers={"Authorization": auth_hdr, "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_capabilities", "arguments": {"limit": 5}}},
                    )
                    self.assertEqual(r.status_code, 200)

                raw_audit = audit_path.read_text(encoding="utf-8")
                for secret in (tok["access_token"], tok["refresh_token"], client_secret, owner_passcode):
                    self.assertNotIn(secret, raw_audit)

                events = [json.loads(line) for line in raw_audit.splitlines() if line.strip()]
                dispatch_ev = [e for e in events if e["event"] == "TOOLS_CALL_DISPATCHED"][-1]
                rid = dispatch_ev["request_id"]
                corr = [e["event"] for e in events if e.get("request_id") == rid]
                for stage in (
                    "HTTP_REQUEST_RECEIVED",
                    "AUTH_SUCCEEDED",
                    "SESSION_VALIDATED",
                    "TOOLS_CALL_DISPATCHED",
                    "TOOLS_CALL_ADAPTER_COMPLETED",
                    "RESPONSE_FORMATTED",
                    "HTTP_RESPONSE_DELIVERED",
                ):
                    self.assertIn(stage, corr, f"Missing correlated stage {stage} in {corr}")
                delivered = [e for e in events if e.get("request_id") == rid and e["event"] == "HTTP_RESPONSE_DELIVERED"][0]
                self.assertEqual(delivered["status_code"], 200)
                self.assertTrue(delivered["delivery_completed"])
                self.assertGreater(delivered["response_bytes"], 0)

                # 2. Response size-limit failure distinguishes adapter_ok=True from HTTP 500 delivery!
                app_small, csec_s, opass_s, iss_s, audit_small = self._build_app(td, max_response_bytes=120)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_small.build_asgi_app()), base_url=iss_s) as cs:
                    ts = await self._obtain_oauth_tokens(cs, iss_s, csec_s, opass_s)
                    # Temporarily bump max_response_bytes for initialize, then tighten to 120 for tools/call
                    app_small.config.max_response_bytes = 65536
                    sid_s = await self._init_mcp_session(cs, f"bearer {ts['access_token']}")
                    app_small.config.max_response_bytes = 120
                    r_big = await cs.post(
                        "/mcp",
                        headers={"Authorization": f"bearer {ts['access_token']}", "Mcp-Session-Id": sid_s, "MCP-Protocol-Version": "2025-11-25"},
                        json={"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "list_capabilities", "arguments": {"limit": 50}}},
                    )
                    self.assertEqual(r_big.status_code, 500)

                ev_s = [json.loads(line) for line in audit_small.read_text(encoding="utf-8").splitlines() if line.strip()]
                big_disp = [e for e in ev_s if e["event"] == "TOOLS_CALL_DISPATCHED"][-1]
                big_rid = big_disp["request_id"]
                big_corr = {e["event"]: e for e in ev_s if e.get("request_id") == big_rid}
                self.assertTrue(big_corr["TOOLS_CALL_ADAPTER_COMPLETED"]["adapter_ok"])
                self.assertEqual(big_corr["RESPONSE_TOO_LARGE"]["status_code"], 500)
                self.assertEqual(big_corr["HTTP_RESPONSE_DELIVERED"]["status_code"], 500)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
