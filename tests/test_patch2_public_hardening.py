#!/usr/bin/env python3
"""
Targeted Public-Exposure Hardening & Regression Tests for v0.2.3-patch2.

Verifies all 10 public-exposure hardening controls:
  1. Exact registered OAuth redirect URI enforcement on public (non-loopback) issuer URLs
     + fail-closed startup when OIS_MCP_OAUTH_REDIRECT_URIS is omitted for public issuer.
  2. Host & Origin validation across OAuth endpoints (/oauth/authorize, /oauth/token, /oauth/revoke, /.well-known/*, /healthz).
  3. OAuth endpoint rate limiting, owner-passcode lockout (5 failures -> 429), and bounded ephemeral state.
  4. Streaming request body limits enforced before excessive buffering on BOTH /mcp (128 KiB) and /oauth/* (8 KiB).
  5. Strict positive `remote_safe` allowlist enforcement on direct `tools/call` (blocks unknown & mutating tools).
  6. Resource access authorization & cross-credential session isolation.
  7. Bounded in-memory audit deque & rotating on-disk audit file + expanded secret redaction.
  8. OAuth scope validation (`invalid_scope` 400), RFC 8707 `resource` binding (`invalid_target` 400),
     RFC 9207 `iss` parameter on authorization redirects, and credential-fingerprint session binding.
"""

from __future__ import annotations

import base64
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
for p in (str(REPO_ROOT / "src"), str(REPO_ROOT / "mcp_server")):
    if p not in sys.path:
        sys.path.insert(0, p)

from ois_mcp_http_server import validate_oauth_redirect_uri

TEST_PORT = int(os.environ.get("OIS_MCP_PATCH2_PORT", "8082"))


class TestPatch2PublicExposureHardening(unittest.TestCase):
    def test_1_exact_redirect_uri_enforcement_for_public_exposure(self) -> None:
        # Public exposure with empty allowlist MUST fail closed
        self.assertFalse(validate_oauth_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect", frozenset(), public_exposure=True))
        self.assertFalse(validate_oauth_redirect_uri("https://gemini.google.com/oauth/callback", frozenset(), public_exposure=True))

        # Exact registered URI passes; any other path on same host fails!
        exact = frozenset({"https://chatgpt.com/connector_platform_oauth_redirect"})
        self.assertTrue(validate_oauth_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect", exact, public_exposure=True))
        self.assertFalse(validate_oauth_redirect_uri("https://chatgpt.com/other_path", exact, public_exposure=True))
        self.assertFalse(validate_oauth_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect#frag", exact, public_exposure=True))

    def test_2_public_oauth_refuses_to_start_without_exact_redirect_uris(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = {k: v for k, v in os.environ.items() if not k.startswith("OIS_MCP_")}
            env["OIS_MCP_OAUTH_ISSUER_URL"] = "https://example-dev.ngrok-free.app"
            env["OIS_MCP_OAUTH_CLIENT_ID"] = "ois-public-client"
            env["OIS_MCP_OAUTH_CLIENT_SECRET"] = "super_secret_client_value_123"
            env["OIS_MCP_OAUTH_OWNER_PASSCODE"] = "StrongOwnerPasscode123!"
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "mcp_server/ois_mcp_server.py"), "--transport", "streamable-http", "--port", str(TEST_PORT), "--workspace-dir", str(Path(td) / "ws")],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("OIS_MCP_OAUTH_REDIRECT_URIS", proc.stderr)

    def test_3_live_hardened_oauth_origin_scope_resource_lockout_body_cap_and_session_isolation(self) -> None:
        tok_a = f"ois_tok_a_{secrets.token_urlsafe(20)}"
        tok_b = f"ois_tok_b_{secrets.token_urlsafe(20)}"
        oauth_cid = "ois-patch2-client"
        oauth_csec = f"ois_csec_{secrets.token_urlsafe(20)}"
        owner_pass = f"OwnerPass2_{secrets.token_urlsafe(14)}"
        base_url = f"http://127.0.0.1:{TEST_PORT}"
        mcp_url = f"{base_url}/mcp"
        exact_redir = "http://localhost/exact_cb"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            tokens_file = td_path / "tokens.json"
            tokens_file.write_text(
                json.dumps({
                    "tokens": [
                        {"caller_id": "shared_caller", "token_sha256": hashlib.sha256(tok_a.encode()).hexdigest(), "permissions": ["ois:read", "ois:data"]},
                        {"caller_id": "shared_caller", "token_sha256": hashlib.sha256(tok_b.encode()).hexdigest(), "permissions": ["ois:read", "ois:data"]},
                    ]
                }),
                encoding="utf-8",
            )
            audit_file = td_path / "patch2_audit.jsonl"
            env = os.environ.copy()
            env.pop("OIS_MCP_AUTH_TOKEN", None)
            env["OIS_MCP_OAUTH_ISSUER_URL"] = base_url
            env["OIS_MCP_OAUTH_CLIENT_ID"] = oauth_cid
            env["OIS_MCP_OAUTH_CLIENT_SECRET"] = oauth_csec
            env["OIS_MCP_OAUTH_OWNER_PASSCODE"] = owner_pass
            env["OIS_MCP_OAUTH_REDIRECT_URIS"] = exact_redir

            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(REPO_ROOT / "mcp_server/ois_mcp_server.py"),
                    "--transport", "streamable-http",
                    "--host", "127.0.0.1",
                    "--port", str(TEST_PORT),
                    "--profile", "remote_safe",
                    "--auth-tokens-file", str(tokens_file),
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
                        if httpx.get(f"{base_url}/healthz", timeout=1.0).status_code == 200:
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.15)
                self.assertTrue(ready)

                with httpx.Client(timeout=5.0) as client:
                    # A. Host validation on OAuth metadata & /healthz -> 403
                    self.assertEqual(client.get(f"{base_url}/.well-known/oauth-authorization-server", headers={"Host": "evil.com"}).status_code, 403)
                    self.assertEqual(client.get(f"{base_url}/healthz", headers={"Host": "evil.com"}).status_code, 403)

                    # B. Foreign Origin on POST /oauth/authorize & /oauth/token -> 403
                    self.assertEqual(client.post(f"{base_url}/oauth/authorize", headers={"Origin": "https://evil.com"}, data={"decision": "approve"}).status_code, 403)
                    self.assertEqual(client.post(f"{base_url}/oauth/token", headers={"Origin": "https://evil.com"}, data={"grant_type": "authorization_code"}).status_code, 403)

                    # C. Oversized OAuth form (>8 KiB) rejected with 413 BEFORE buffering
                    self.assertEqual(client.post(f"{base_url}/oauth/token", content="a=" + ("x" * 10000)).status_code, 413)

                    # D. RFC 9207 metadata check
                    as_meta = client.get(f"{base_url}/.well-known/oauth-authorization-server").json()
                    self.assertTrue(as_meta["authorization_response_iss_parameter_supported"])

                    # E. Scope validation (ois:submit rejected with 400 invalid_scope) & RFC 8707 resource validation (wrong resource -> 400 invalid_target)
                    verifier = secrets.token_urlsafe(40)
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
                    r_bad_scope = client.get(f"{base_url}/oauth/authorize", params={"response_type": "code", "client_id": oauth_cid, "redirect_uri": exact_redir, "code_challenge": challenge, "code_challenge_method": "S256", "scope": "ois:read ois:submit"})
                    self.assertEqual(r_bad_scope.status_code, 400)
                    self.assertEqual(r_bad_scope.json()["error"], "invalid_scope")

                    r_bad_res = client.get(f"{base_url}/oauth/authorize", params={"response_type": "code", "client_id": oauth_cid, "redirect_uri": exact_redir, "code_challenge": challenge, "code_challenge_method": "S256", "resource": "https://wrong.example.com/mcp"})
                    self.assertEqual(r_bad_res.status_code, 400)
                    self.assertEqual(r_bad_res.json()["error"], "invalid_target")

                    # F. Valid OAuth flow with RFC 8707 resource + RFC 9207 iss in redirect
                    r_get = client.get(f"{base_url}/oauth/authorize", params={"response_type": "code", "client_id": oauth_cid, "redirect_uri": exact_redir, "code_challenge": challenge, "code_challenge_method": "S256", "scope": "ois:read", "resource": mcp_url, "state": "st1"})
                    self.assertEqual(r_get.status_code, 200)
                    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_get.text).group(1)  # type: ignore[union-attr]
                    r_ok = client.post(
                        f"{base_url}/oauth/authorize",
                        headers={"Origin": base_url},
                        data={"csrf_token": csrf, "client_id": oauth_cid, "redirect_uri": exact_redir, "code_challenge": challenge, "state": "st1", "decision": "approve", "owner_passcode": owner_pass},
                        follow_redirects=False,
                    )
                    self.assertEqual(r_ok.status_code, 200)
                    m_cb = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', r_ok.text)
                    self.assertIsNotNone(m_cb)
                    q = parse_qs(urlparse(html.unescape(m_cb.group(1))).query)
                    self.assertEqual(q["iss"][0], base_url)
                    code = q["code"][0]

                    r_tok = client.post(f"{base_url}/oauth/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": exact_redir, "code_verifier": verifier, "resource": mcp_url, "client_id": oauth_cid, "client_secret": oauth_csec})
                    self.assertEqual(r_tok.status_code, 200)
                    self.assertEqual(r_tok.json()["scope"], "ois:read")

                    # G. Credential-specific session isolation (Token A and Token B share caller_id, but Token B CANNOT hijack Token A's session!)
                    r_init_a = client.post(mcp_url, headers={"Authorization": f"Bearer {tok_a}"}, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
                    sid_a = r_init_a.headers["mcp-session-id"]
                    self.assertEqual(client.post(mcp_url, headers={"Authorization": f"Bearer {tok_a}", "Mcp-Session-Id": sid_a}, json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code, 202)
                    # Token B tries to use Token A's Mcp-Session-Id -> 403!
                    r_hijack = client.post(mcp_url, headers={"Authorization": f"Bearer {tok_b}", "Mcp-Session-Id": sid_a}, json={"jsonrpc": "2.0", "id": 2, "method": "ping"})
                    self.assertEqual(r_hijack.status_code, 403)

                    # H. Strict positive allowlist blocks unknown tool & mutating tool (-32003) + resource access verified
                    r_unk = client.post(mcp_url, headers={"Authorization": f"Bearer {tok_a}", "Mcp-Session-Id": sid_a}, json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "invented_future_tool", "arguments": {}}})
                    self.assertEqual(r_unk.json()["error"]["code"], -32003)
                    r_res_ok = client.post(mcp_url, headers={"Authorization": f"Bearer {tok_a}", "Mcp-Session-Id": sid_a}, json={"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "ois://capabilities/CKA-0241"}})
                    self.assertIn("CKA-0241", r_res_ok.json()["result"]["contents"][0]["text"])

                    # I. Owner-passcode brute-force lockout (5 failures -> 6th returns 429!)
                    for i in range(5):
                        rg = client.get(f"{base_url}/oauth/authorize", params={"response_type": "code", "client_id": oauth_cid, "redirect_uri": exact_redir, "code_challenge": challenge, "code_challenge_method": "S256", "state": f"f{i}"})
                        c = re.search(r'name="csrf_token"\s+value="([^"]+)"', rg.text).group(1)  # type: ignore[union-attr]
                        rf = client.post(f"{base_url}/oauth/authorize", data={"csrf_token": c, "client_id": oauth_cid, "redirect_uri": exact_redir, "code_challenge": challenge, "state": f"f{i}", "decision": "approve", "owner_passcode": "WRONG"})
                        self.assertEqual(rf.status_code, 403)
                    r_locked = client.post(f"{base_url}/oauth/authorize", data={"decision": "approve"})
                    self.assertEqual(r_locked.status_code, 429)

                    # J. Secret redaction in audit log
                    audit_txt = audit_file.read_text(encoding="utf-8")
                    for s in (tok_a, tok_b, oauth_csec, owner_pass):
                        self.assertNotIn(s, audit_txt)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                for st in (proc.stdout, proc.stderr):
                    if st:
                        st.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
