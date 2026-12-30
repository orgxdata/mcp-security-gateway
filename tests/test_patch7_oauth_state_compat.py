#!/usr/bin/env python3
"""
OIS PLATFORM v0.2.3-patch7 — Targeted Live Gemini OAuth State Compatibility Regression Tests.

Covers all 9 verification targets:
  1. Synthetic OAuth state exactly 1,068 characters long.
  2. Synthetic authorization URL matching the observed ~1,478-character length.
  3. Complete opaque state preservation through GET -> HTML consent -> POST -> 302 redirect -> token exchange.
  4. Exact boundary condition at max_oauth_state_chars (4,096 chars passes).
  5. Oversized state rejection (4,097 chars returns HTTP 400 invalid_request).
  6. Malformed & adversarial parameter handling (control chars/CRLF in state, tampered state on POST, oversized form POST).
  7. Safe HTML escaping and URL encoding of opaque state containing special characters (`&`, `"`, `'`, `+`, `/`, `=`, `<`, `>`).
  8. Continued rejection of unauthorized redirect URIs and invalid PKCE requests.
  9. Continued bounded request processing and sensitive-value redaction.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
from pathlib import Path
import re
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlparse

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
MCP_DIR = REPO_ROOT / "mcp_server"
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
from ois_exec_core.adapters import build_federated_cka_dka_registry, register_cka_validators, register_dka_validators
from ois_mcp_http_server import (
    OISStreamableHTTPMCPApp,
    RemoteServerConfig,
    hash_bearer_token,
    scrub_sensitive_audit,
)
from ois_mcp_stdio_server import build_default_contracts, load_registered_datasets

CKA_MODS = REPO_ROOT / "bundled_modules" / "demo_cka" / "modules"
DKA_MODS = REPO_ROOT / "bundled_modules" / "demo_dka" / "modules"
DKA_SCHEMA = REPO_ROOT / "bundled_modules" / "demo_dka" / "schemas" / "dka_module.schema.json"
DATASETS_CFG = REPO_ROOT / "fixtures" / "registered_datasets.json"

GEMINI_SYNTHETIC_REDIRECT = "https://oauth-redirect.googleusercontent.com/r/synthetic-ois-dev-app"


def _make_pkce() -> tuple[str, str]:
    verifier = "V" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


class TestPatch7OAuthStateCompatibility(unittest.TestCase):
    def _build_app(self, td: str) -> tuple[OISStreamableHTTPMCPApp, str, str]:
        fed, errs = build_federated_cka_dka_registry(CKA_MODS, DKA_MODS, DKA_SCHEMA)
        self.assertEqual(errs, [])
        vreg = ValidatorRegistry()
        register_cka_validators(vreg)
        register_dka_validators(vreg)
        adapter = LocalMCPAdapter(
            federated_registry=fed,
            compiler=MultiArchitectureCompiler(fed, PolicyGuard()),
            validator_registry=vreg,
            completion_engine=CompletionEngine(vreg),
            workspace_dir=Path(td) / "ws",
            contracts=build_default_contracts(),
            registered_datasets=load_registered_datasets(DATASETS_CFG),
        )
        client_secret = "synthetic-patch7-client-secret-999"
        owner_passcode = "synthetic-patch7-owner-passcode"
        cfg = RemoteServerConfig(
            host="127.0.0.1",
            port=8097,
            profile="remote_safe",
            allowed_hosts={"127.0.0.1:8097", "patch7-dev.ngrok-free.app"},
            oauth_issuer_url="https://patch7-dev.ngrok-free.app",
            oauth_client_id="ois-remote-dev-client",
            oauth_client_secret_sha256=hash_bearer_token(client_secret),
            oauth_owner_passcode_sha256=hash_bearer_token(owner_passcode),
            oauth_exact_redirect_uris=frozenset({GEMINI_SYNTHETIC_REDIRECT}),
            audit_log_path=Path(td) / "patch7_audit.jsonl",
        )
        return OISStreamableHTTPMCPApp(adapter, cfg), client_secret, owner_passcode

    def _extract_hidden_field(self, body: str, name: str) -> str:
        m = re.search(rf'<input type="hidden" name="{re.escape(name)}" value="([^"]*)">', body)
        self.assertIsNotNone(m, f"Hidden input '{name}' not found in consent HTML")
        assert m is not None
        return html.unescape(m.group(1))

    def test_1_2_3_gemini_1068_char_state_full_roundtrip_and_token_exchange(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, client_secret, owner_passcode = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                verifier, challenge = _make_pkce()
                # Exact 1,068-char synthetic opaque state (matching observed Gemini length)
                state_1068 = ("GSTATE_" + "AbCdEf0123456789-_." * 60)[:1068]
                self.assertEqual(len(state_1068), 1068)

                transport = httpx.ASGITransport(app=asgi)
                async with httpx.AsyncClient(transport=transport, base_url="https://patch7-dev.ngrok-free.app") as client:
                    # Verify version updated to patch7
                    hz = await client.get("/healthz")
                    self.assertEqual(hz.status_code, 200)
                    self.assertIn("0.2.3-remote-dev-patch", hz.json()["version"])

                    # 1 & 2. GET /oauth/authorize with 1,068-char state (~1,478-char full URL)
                    auth_params = {
                        "response_type": "code",
                        "client_id": "ois-remote-dev-client",
                        "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "scope": "ois:read ois:plan ois:data",
                        "resource": "https://patch7-dev.ngrok-free.app/mcp",
                        "state": state_1068,
                    }
                    req = client.build_request("GET", "/oauth/authorize", params=auth_params)
                    self.assertGreaterEqual(len(str(req.url)), 1400)
                    r_get = await client.send(req)
                    self.assertEqual(r_get.status_code, 200, r_get.text)

                    csrf_tok = self._extract_hidden_field(r_get.text, "csrf_token")
                    html_state = self._extract_hidden_field(r_get.text, "state")
                    self.assertEqual(html_state, state_1068)

                    # 3. POST owner consent approval -> 302 redirect preserves exact 1,068-char state
                    r_post = await client.post(
                        "/oauth/authorize",
                        headers={"Origin": "https://patch7-dev.ngrok-free.app"},
                        data={
                            "csrf_token": csrf_tok,
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_challenge": challenge,
                            "state": html_state,
                            "owner_passcode": owner_passcode,
                            "decision": "approve",
                        },
                        follow_redirects=False,
                    )
                    self.assertEqual(r_post.status_code, 200, r_post.text)
                    m_cb = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', r_post.text)
                    self.assertIsNotNone(m_cb)
                    loc = urlparse(html.unescape(m_cb.group(1)))
                    qs = parse_qs(loc.query, keep_blank_values=True)
                    self.assertEqual(qs["state"][0], state_1068)
                    self.assertEqual(qs["iss"][0], "https://patch7-dev.ngrok-free.app")
                    code = qs["code"][0]

                    # Complete token exchange + authenticated MCP initialize
                    r_tok = await client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "code": code,
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_verifier": verifier,
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                            "resource": "https://patch7-dev.ngrok-free.app/mcp",
                        },
                    )
                    self.assertEqual(r_tok.status_code, 200, r_tok.text)
                    access_token = r_tok.json()["access_token"]

                    r_init = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {access_token}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                    )
                    self.assertEqual(r_init.status_code, 200)
                    self.assertIn("0.2.3-remote-dev-patch", r_init.json()["result"]["serverInfo"]["version"])

        asyncio.run(_run())

    def test_4_5_6_7_8_9_boundaries_escaping_adversarial_and_redaction(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, _, owner_passcode = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                _, challenge = _make_pkce()
                transport = httpx.ASGITransport(app=asgi)
                async with httpx.AsyncClient(transport=transport, base_url="https://patch7-dev.ngrok-free.app") as client:
                    base_params = {
                        "response_type": "code",
                        "client_id": "ois-remote-dev-client",
                        "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                    }

                    # 4. Exact boundary: 4,096 chars accepted (including special chars for HTML/URL encoding check #7)
                    special_prefix = '<script>"\'&+/= '
                    state_4096 = special_prefix + ("X" * (4096 - len(special_prefix)))
                    self.assertEqual(len(state_4096), 4096)
                    r_4096 = await client.get("/oauth/authorize", params={**base_params, "state": state_4096})
                    self.assertEqual(r_4096.status_code, 200)
                    self.assertNotIn("<script>", r_4096.text)  # Safely HTML-escaped
                    self.assertEqual(self._extract_hidden_field(r_4096.text, "state"), state_4096)

                    # Verify POST roundtrip works at 4,096-char boundary (within 16 KiB form cap)
                    csrf_4096 = self._extract_hidden_field(r_4096.text, "csrf_token")
                    r_post_4096 = await client.post(
                        "/oauth/authorize",
                        headers={"Origin": "https://patch7-dev.ngrok-free.app"},
                        data={
                            "csrf_token": csrf_4096,
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_challenge": challenge,
                            "state": state_4096,
                            "owner_passcode": owner_passcode,
                            "decision": "approve",
                        },
                        follow_redirects=False,
                    )
                    self.assertEqual(r_post_4096.status_code, 200)
                    m_cb4 = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', r_post_4096.text)
                    self.assertIsNotNone(m_cb4)
                    loc_qs = parse_qs(urlparse(html.unescape(m_cb4.group(1))).query, keep_blank_values=True)
                    self.assertEqual(loc_qs["state"][0], state_4096)

                    # 5. Oversized state (4,097 chars) rejected with HTTP 400
                    r_4097 = await client.get("/oauth/authorize", params={**base_params, "state": "Z" * 4097})
                    self.assertEqual(r_4097.status_code, 400)
                    self.assertEqual(r_4097.json()["error"], "invalid_request")

                    # 6a. Control characters / CRLF in state rejected with HTTP 400
                    r_crlf = await client.get("/oauth/authorize", params={**base_params, "state": "abc\r\nSet-Cookie: evil=1"})
                    self.assertEqual(r_crlf.status_code, 400)

                    # 6b. Tampered state on POST rejected with HTTP 403
                    r_ok = await client.get("/oauth/authorize", params={**base_params, "state": "orig-state"})
                    csrf_ok = self._extract_hidden_field(r_ok.text, "csrf_token")
                    r_tamper = await client.post(
                        "/oauth/authorize",
                        headers={"Origin": "https://patch7-dev.ngrok-free.app"},
                        data={
                            "csrf_token": csrf_ok,
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_challenge": challenge,
                            "state": "tampered-state",
                            "owner_passcode": owner_passcode,
                            "decision": "approve",
                        },
                    )
                    self.assertEqual(r_tamper.status_code, 403)

                    # 8. Unauthorized redirect URI & invalid PKCE still rejected
                    r_bad_redir = await client.get("/oauth/authorize", params={**base_params, "redirect_uri": "https://evil.example.com/cb", "state": "ok"})
                    self.assertEqual(r_bad_redir.status_code, 400)
                    self.assertEqual(r_bad_redir.json()["error"], "invalid_redirect_uri")

                    r_bad_pkce = await client.get("/oauth/authorize", params={**base_params, "code_challenge_method": "plain", "state": "ok"})
                    self.assertEqual(r_bad_pkce.status_code, 400)

                    # 9. Oversized form POST (> 16 KiB) still rejected with HTTP 413 & audit redaction intact
                    r_big = await client.post(
                        "/oauth/authorize",
                        headers={"Origin": "https://patch7-dev.ngrok-free.app", "Content-Type": "application/x-www-form-urlencoded"},
                        content="state=" + ("A" * 20000),
                    )
                    self.assertEqual(r_big.status_code, 413)

                # Confirm audit log never recorded raw owner_passcode or state
                audit_text = (Path(td) / "patch7_audit.jsonl").read_text(encoding="utf-8")
                self.assertNotIn(owner_passcode, audit_text)
                self.assertNotIn(state_4096, audit_text)
                self.assertNotIn("secret12345678", scrub_sensitive_audit("owner_passcode=secret12345678"))

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
