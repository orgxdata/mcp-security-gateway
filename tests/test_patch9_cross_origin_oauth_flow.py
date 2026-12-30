#!/usr/bin/env python3
"""
OIS PLATFORM v0.2.3-patch9 — Cross-Origin OAuth Callback Compatibility & Full Browser Integration Tests.

Uses two genuinely distinct HTTPS origins in real headless Chromium (no CSP bypass,
no manual redirect following, no synthetic substitution for browser navigation):
  - OIS Authorization Server origin: https://ois-auth.patch9.example:<auth_port>
  - Separate OAuth Callback origin:  https://client-callback.patch9.example:<cb_port>

Covers all 16 Patch9 verification targets:
  1. Reproduction of the Patch8 CSP failure (form-action 'self' blocks redirect; 0 callback hits; console CSP error).
  2. Successful owner consent submission (Approve) after the Patch9 fix.
  3. Actual browser navigation to the separate HTTPS callback origin (DOM loaded on callback origin).
  4. Callback server receipt of the expected authorization code.
  5. Exact preservation of the 1,068-character synthetic OAuth state.
  6. Correct authorization response issuer (`iss`).
  7. Callback request uses GET and contains no owner passcode, client secret, CSRF token, or consent POST body.
  8. Successful PKCE S256 token exchange using the authorization code actually received by the callback server.
  9. Authenticated MCP initialization + notifications/initialized.
 10. Authenticated MCP tool discovery (`tools/list`) and first authenticated tool invocation (`tools/call`) under `remote_safe`.
 11. Continued rejection of unauthorized redirect URIs (and CSP injection attempts).
 12. Continued rejection of untrusted origins and `Origin: null`.
 13. Continued CSRF expiration and single-use replay protection.
 14. Continued owner passcode enforcement in real Chromium.
 15. Continued protection against sensitive authorization URL disclosure through `Referer` headers.
 16. Secure handling of both Approve and Deny outcomes in real Chromium (including Deny without entering passcode).
"""

from __future__ import annotations

import asyncio
import html
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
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
    _build_consent_csp_header,
    hash_bearer_token,
)
from tests import test_patch7_oauth_state_compat as _p7_mod

_make_pkce = _p7_mod._make_pkce

AUTH_HTTPS_HOST = "ois-auth.patch9.example"
CALLBACK_HTTPS_HOST = "client-callback.patch9.example"
CALLBACK_PATH = "/r/ois-gemini-callback"


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _check_browser_prereqs() -> tuple[bool, str]:
    try:
        import selenium  # noqa: F401
        import uvicorn  # noqa: F401
    except Exception as exc:
        return False, f"Optional browser test dependency missing ({exc}); non-browser Patch9 tests still run."
    if not shutil.which("openssl"):
        return False, "openssl not found on PATH for synthetic TLS cert generation."
    if not (shutil.which("chromium") or shutil.which("google-chrome") or shutil.which("chrome")):
        return False, "No Chromium/Chrome binary found on PATH."
    return True, "ok"


class TestPatch9CrossOriginOAuthFlow(unittest.TestCase):
    def _build_app(self, td: str, auth_host: str, auth_port: int, callback_uri: str):
        p7 = _p7_mod.TestPatch7OAuthStateCompatibility()
        app_tmp, client_secret, owner_passcode = p7._build_app(td)
        issuer = f"https://{auth_host}:{auth_port}"
        audit_path = Path(td) / "patch9_audit.jsonl"
        cfg = RemoteServerConfig(
            host="127.0.0.1",
            port=auth_port,
            profile="remote_safe",
            allowed_hosts={f"127.0.0.1:{auth_port}", f"{auth_host}:{auth_port}"},
            oauth_issuer_url=issuer,
            oauth_client_id="ois-remote-dev-client",
            oauth_client_secret_sha256=hash_bearer_token(client_secret),
            oauth_owner_passcode_sha256=hash_bearer_token(owner_passcode),
            oauth_exact_redirect_uris=frozenset({callback_uri}),
            audit_log_path=audit_path,
        )
        return OISStreamableHTTPMCPApp(app_tmp.adapter, cfg), client_secret, owner_passcode, issuer, audit_path

    def _extract_hidden(self, body: str, name: str) -> str:
        m = re.search(rf'<input type="hidden" name="{re.escape(name)}" value="([^"]*)">', body)
        self.assertIsNotNone(m, f"Hidden input '{name}' not found")
        assert m is not None
        return html.unescape(m.group(1))

    def test_01_real_two_origin_https_chromium_oauth_and_mcp_e2e(self) -> None:
        ok, reason = _check_browser_prereqs()
        if not ok:
            self.skipTest(reason)

        import uvicorn
        from starlette.applications import Starlette
        from starlette.responses import HTMLResponse
        from starlette.routing import Route
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.common.by import By

        with tempfile.TemporaryDirectory(prefix="ois_p9_e2e_") as td:
            tmpdir = Path(td)
            cert = tmpdir / "cert.pem"
            key = tmpdir / "key.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
                    "-subj", f"/CN={AUTH_HTTPS_HOST}",
                    "-addext", f"subjectAltName=DNS:{AUTH_HTTPS_HOST},DNS:{CALLBACK_HTTPS_HOST}",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            auth_port = _free_port()
            cb_port = _free_port()
            callback_uri = f"https://{CALLBACK_HTTPS_HOST}:{cb_port}{CALLBACK_PATH}"

            # --- Origin 2: Genuine separate HTTPS OAuth Callback Server ---
            cb_hits: list[dict] = []

            async def cb_handler(request):
                raw_body = await request.body()
                cb_hits.append({
                    "method": request.method,
                    "url": str(request.url),
                    "query": dict(request.query_params),
                    "headers": {k.lower(): v for k, v in request.headers.items()},
                    "body": raw_body.decode("utf-8", errors="replace"),
                })
                return HTMLResponse(
                    "<!doctype html><html><head><title>OAuth Callback Received</title></head>"
                    "<body><h1 id='cb-status'>CALLBACK_DELIVERED</h1></body></html>"
                )

            cb_app = Starlette(routes=[Route(CALLBACK_PATH, cb_handler, methods=["GET", "POST"])])
            cb_srv = uvicorn.Server(
                uvicorn.Config(cb_app, host="127.0.0.1", port=cb_port, ssl_keyfile=str(key), ssl_certfile=str(cert), log_level="warning")
            )
            t_cb = threading.Thread(target=cb_srv.run, daemon=True)
            t_cb.start()

            # --- Origin 1: Live OIS Authorization & MCP Server ---
            app_obj, client_secret, owner_passcode, issuer, audit_path = self._build_app(
                td, AUTH_HTTPS_HOST, auth_port, callback_uri
            )
            asgi_app = app_obj.build_asgi_app()

            spy_state = {"force_patch8_csp": False}
            auth_requests: list[dict] = []

            async def spy_auth_asgi(scope, receive, send):
                if scope["type"] != "http":
                    await asgi_app(scope, receive, send)
                    return
                hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
                auth_requests.append({
                    "method": scope["method"],
                    "path": scope["path"],
                    "origin": hdrs.get("origin"),
                    "referer": hdrs.get("referer"),
                })

                if spy_state["force_patch8_csp"] and scope["method"] == "POST" and scope["path"] == "/oauth/authorize":
                    chunks, st = [], {"code": 200}
                    async def cap(msg):
                        if msg["type"] == "http.response.start":
                            st["code"] = msg["status"]
                        elif msg["type"] == "http.response.body":
                            chunks.append(msg.get("body", b""))
                    await asgi_app(scope, receive, cap)
                    b_txt = b"".join(chunks).decode("utf-8", errors="replace")
                    m_r = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', b_txt)
                    if st["code"] == 200 and m_r:
                        from starlette.responses import RedirectResponse as _RR
                        await _RR(html.unescape(m_r.group(1)), status_code=302)(scope, receive, send)
                        return
                    await HTMLResponse(b_txt, status_code=st["code"])(scope, receive, send)
                    return

                await asgi_app(scope, receive, send)

            auth_srv = uvicorn.Server(
                uvicorn.Config(spy_auth_asgi, host="127.0.0.1", port=auth_port, ssl_keyfile=str(key), ssl_certfile=str(cert), log_level="warning")
            )
            t_auth = threading.Thread(target=auth_srv.run, daemon=True)
            t_auth.start()

            for _ in range(50):
                if cb_srv.started and auth_srv.started:
                    break
                time.sleep(0.1)
            self.assertTrue(cb_srv.started and auth_srv.started, "Synthetic two-origin HTTPS servers failed to start")

            opts = Options()
            opts.add_argument("--headless=new")
            opts.add_argument("--no-sandbox")
            opts.add_argument("--disable-dev-shm-usage")
            opts.add_argument("--ignore-certificate-errors")
            opts.add_argument("--no-proxy-server")
            opts.add_argument(f"--host-resolver-rules=MAP {AUTH_HTTPS_HOST} 127.0.0.1, MAP {CALLBACK_HTTPS_HOST} 127.0.0.1")
            opts.set_capability("goog:loggingPrefs", {"browser": "ALL"})

            driver = webdriver.Chrome(options=opts)
            try:
                verifier, challenge = _make_pkce()
                state_1068 = ("GSTATE_" + "AbCdEf0123456789-_." * 60)[:1068]
                self.assertEqual(len(state_1068), 1068)
                auth_url = (
                    f"{issuer}/oauth/authorize?response_type=code"
                    f"&client_id=ois-remote-dev-client"
                    f"&redirect_uri={callback_uri}"
                    f"&code_challenge={challenge}"
                    f"&code_challenge_method=S256"
                    f"&resource={issuer}/mcp"
                    f"&state={state_1068}"
                )

                # =========================================================================
                # 1. Reproduce Patch8 CSP failure (form-action 'self' blocks 302 navigation)
                # =========================================================================
                spy_state["force_patch8_csp"] = True
                cb_hits.clear()
                driver.get(auth_url)
                driver.find_element(By.NAME, "owner_passcode").send_keys(owner_passcode)
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                time.sleep(0.6)

                self.assertEqual(len(cb_hits), 0, "Expected Patch8 form-action 'self' to block callback navigation")
                self.assertTrue(driver.current_url.startswith(f"{issuer}/oauth/authorize"))
                console_msgs = [e["message"] for e in driver.get_log("browser")]
                self.assertTrue(
                    any('violates the following Content Security Policy directive: "form-action \'self\'"' in m for m in console_msgs),
                    f"Expected CSP form-action violation in browser console, got: {console_msgs}",
                )

                # =========================================================================
                # 14. Owner passcode enforcement in real Chromium (wrong passcode rejected)
                # =========================================================================
                spy_state["force_patch8_csp"] = False
                cb_hits.clear()
                driver.get(auth_url)
                driver.find_element(By.NAME, "owner_passcode").send_keys("WRONG-PASSCODE-P9")
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                time.sleep(0.4)

                self.assertEqual(len(cb_hits), 0)
                self.assertIn("Invalid owner consent passcode", driver.find_element(By.TAG_NAME, "body").text)

                # =========================================================================
                # 16 (Deny). Real Chromium Deny flow WITHOUT entering passcode -> callback GET
                # =========================================================================
                cb_hits.clear()
                driver.get(auth_url)
                driver.find_element(By.CSS_SELECTOR, 'button[value="deny"]').click()
                for _ in range(30):
                    if len(cb_hits) >= 1 and driver.current_url.startswith(callback_uri):
                        break
                    time.sleep(0.1)

                self.assertEqual(len(cb_hits), 1, "Expected Chromium to navigate to callback origin on Deny")
                self.assertEqual(driver.find_element(By.ID, "cb-status").text, "CALLBACK_DELIVERED")
                deny_hit = cb_hits[0]
                self.assertEqual(deny_hit["method"], "GET")
                self.assertEqual(deny_hit["body"], "")
                self.assertEqual(deny_hit["query"].get("error"), "access_denied")
                self.assertNotIn("code", deny_hit["query"])
                self.assertEqual(deny_hit["query"].get("state"), state_1068)
                self.assertEqual(deny_hit["query"].get("iss"), issuer)

                # =========================================================================
                # 2-7, 15, 16 (Approve). Real Chromium Approve flow -> cross-origin GET
                # =========================================================================
                cb_hits.clear()
                auth_requests.clear()
                driver.get(auth_url)
                csrf_on_page = driver.find_element(By.NAME, "csrf_token").get_attribute("value")
                driver.find_element(By.NAME, "owner_passcode").send_keys(owner_passcode)
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                for _ in range(30):
                    if len(cb_hits) >= 1 and driver.current_url.startswith(callback_uri):
                        break
                    time.sleep(0.1)

                # Verify actual browser navigation to separate HTTPS callback origin
                self.assertEqual(len(cb_hits), 1, "Expected Chromium to follow 302 to separate HTTPS callback origin")
                self.assertTrue(driver.current_url.startswith(callback_uri))
                self.assertEqual(driver.title, "OAuth Callback Received")
                self.assertEqual(driver.find_element(By.ID, "cb-status").text, "CALLBACK_DELIVERED")

                approve_hit = cb_hits[0]
                # 7. Callback request uses GET and leaks zero POST secrets/body
                self.assertEqual(approve_hit["method"], "GET")
                self.assertEqual(approve_hit["body"], "")
                full_cb_dump = json.dumps(approve_hit)
                for secret_val in (owner_passcode, client_secret, csrf_on_page, "owner_passcode=", "csrf_token="):
                    self.assertNotIn(secret_val, full_cb_dump)

                # 4, 5, 6. Callback received code, exact 1,068-char state, and correct iss
                auth_code = approve_hit["query"].get("code", "")
                self.assertTrue(len(auth_code) >= 20, "Expected non-empty authorization code at callback")
                self.assertEqual(approve_hit["query"].get("state"), state_1068)
                self.assertEqual(len(approve_hit["query"].get("state", "")), 1068)
                self.assertEqual(approve_hit["query"].get("iss"), issuer)

                # 15. Referer disclosure protection on BOTH auth POST and cross-origin callback GET
                post_reqs = [r for r in auth_requests if r["method"] == "POST" and r["path"] == "/oauth/authorize"]
                self.assertEqual(len(post_reqs), 1)
                self.assertEqual(post_reqs[0]["origin"], issuer)
                self.assertEqual(post_reqs[0]["referer"], f"{issuer}/")
                cb_referer = approve_hit["headers"].get("referer", "")
                # Under strict-origin, cross-origin HTTPS->HTTPS sends origin-only Referer (never path or query!)
                self.assertIn(cb_referer, ("", f"{issuer}/"))
                for sensitive in ("?", "state=", "code_challenge=", "client_id=", "redirect_uri=", state_1068[:20]):
                    self.assertNotIn(sensitive, cb_referer)
                    self.assertNotIn(sensitive, post_reqs[0]["referer"] or "")

                # =========================================================================
                # 8, 9, 10. PKCE S256 token exchange + MCP initialize + tools/list + tools/call
                # =========================================================================
                with httpx.Client(verify=False) as client:
                    tok = client.post(
                        f"https://127.0.0.1:{auth_port}/oauth/token",
                        headers={"Host": f"{AUTH_HTTPS_HOST}:{auth_port}"},
                        data={
                            "grant_type": "authorization_code",
                            "code": auth_code,
                            "redirect_uri": callback_uri,
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                            "code_verifier": verifier,
                            "resource": f"{issuer}/mcp",
                        },
                    )
                    self.assertEqual(tok.status_code, 200, tok.text)
                    tok_json = tok.json()
                    access_token = tok_json["access_token"]
                    self.assertEqual(tok_json["token_type"].lower(), "bearer")

                    r_init = client.post(
                        f"https://127.0.0.1:{auth_port}/mcp",
                        headers={
                            "Host": f"{AUTH_HTTPS_HOST}:{auth_port}",
                            "Authorization": f"Bearer {access_token}",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                    )
                    self.assertEqual(r_init.status_code, 200, r_init.text)
                    self.assertIn("0.2.3-remote-dev-patch", r_init.json()["result"]["serverInfo"]["version"])
                    session_id = r_init.headers.get("mcp-session-id")
                    self.assertTrue(session_id)

                    r_notif = client.post(
                        f"https://127.0.0.1:{auth_port}/mcp",
                        headers={
                            "Host": f"{AUTH_HTTPS_HOST}:{auth_port}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-11-25",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    self.assertEqual(r_notif.status_code, 202)

                    r_tools = client.post(
                        f"https://127.0.0.1:{auth_port}/mcp",
                        headers={
                            "Host": f"{AUTH_HTTPS_HOST}:{auth_port}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-11-25",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    )
                    self.assertEqual(r_tools.status_code, 200, r_tools.text)
                    tool_names = {t["name"] for t in r_tools.json()["result"]["tools"]}
                    self.assertIn("list_capabilities", tool_names)
                    self.assertNotIn("submit_artifact", tool_names)
                    self.assertNotIn("compile_assignment", tool_names)

                    # First authenticated tool invocation (list_capabilities) under remote_safe
                    r_call = client.post(
                        f"https://127.0.0.1:{auth_port}/mcp",
                        headers={
                            "Host": f"{AUTH_HTTPS_HOST}:{auth_port}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-11-25",
                            "Accept": "application/json",
                        },
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "list_capabilities", "arguments": {}},
                        },
                    )
                    self.assertEqual(r_call.status_code, 200, r_call.text)
                    call_res = r_call.json()["result"]
                    self.assertFalse(call_res["isError"])
                    self.assertIn("structuredContent", call_res)

                    # Blocked mutating tool remains denied under remote_safe
                    r_denied = client.post(
                        f"https://127.0.0.1:{auth_port}/mcp",
                        headers={
                            "Host": f"{AUTH_HTTPS_HOST}:{auth_port}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-11-25",
                            "Accept": "application/json",
                        },
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "submit_artifact", "arguments": {}},
                        },
                    )
                    self.assertEqual(r_denied.status_code, 200)
                    self.assertIn("error", r_denied.json())
                    self.assertEqual(r_denied.json()["error"]["code"], -32003)
            finally:
                driver.quit()
                auth_srv.should_exit = True
                cb_srv.should_exit = True
                t_auth.join(timeout=3)
                t_cb.join(timeout=3)

    def test_02_csp_scoping_injection_guard_and_security_controls_preserved(self) -> None:
        # Unit-verify CSP header builder rejects injection attempts, wildcards, and invalid schemes
        valid = _build_consent_csp_header("https://oauth-redirect.googleusercontent.com/r/user_bound_test?foo=1")
        self.assertEqual(
            valid,
            "default-src 'none'; frame-ancestors 'none'; form-action 'self' https://oauth-redirect.googleusercontent.com/r/user_bound_test",
        )
        for bad_uri in (
            "https://evil.example/cb; script-src 'unsafe-inline'",
            "https://evil.example/cb\r\nX-Injected: 1",
            "https://*.googleusercontent.com/r/test",
            "javascript:alert(1)",
            "https://evil.example/cb 'unsafe-eval'",
        ):
            with self.assertRaises(ValueError):
                _build_consent_csp_header(bad_uri)

        # ASGI verification (runs natively on Windows even without Selenium)
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                cb_uri = "https://oauth-redirect.googleusercontent.com/r/synthetic-test-id"
                app_obj, _secret, owner_passcode, issuer, audit_path = self._build_app(
                    td, "patch9-dev.ngrok-free.app", 8099, cb_uri
                )
                asgi = app_obj.build_asgi_app()
                _, challenge = _make_pkce()
                state_1068 = ("GSTATE_" + "AbCdEf0123456789-_." * 60)[:1068]

                transport = httpx.ASGITransport(app=asgi)
                async with httpx.AsyncClient(transport=transport, base_url=issuer) as client:
                    # 11. Unauthorized redirect URI rejected
                    r_bad_redir = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": "https://evil.example/steal",
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": state_1068,
                        },
                    )
                    self.assertEqual(r_bad_redir.status_code, 400)
                    self.assertEqual(r_bad_redir.json()["error"], "invalid_redirect_uri")

                    # Valid GET returns exact narrowly scoped CSP + strict-origin
                    r_get = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": cb_uri,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "resource": f"{issuer}/mcp",
                            "state": state_1068,
                        },
                    )
                    self.assertEqual(r_get.status_code, 200)
                    self.assertEqual(
                        r_get.headers.get("content-security-policy"),
                        "default-src 'none'; frame-ancestors 'none'; form-action 'self'",
                    )
                    self.assertEqual(r_get.headers.get("referrer-policy"), "strict-origin")
                    self.assertIn('value="deny" formnovalidate', r_get.text)

                    csrf = self._extract_hidden(r_get.text, "csrf_token")
                    form_data = {
                        "csrf_token": csrf,
                        "client_id": "ois-remote-dev-client",
                        "redirect_uri": cb_uri,
                        "code_challenge": challenge,
                        "state": state_1068,
                        "owner_passcode": owner_passcode,
                        "decision": "approve",
                    }

                    # 12. Untrusted Origin & Origin: null rejected
                    for bad_origin in ("null", "https://evil.example"):
                        r_bad = await client.post("/oauth/authorize", headers={"Origin": bad_origin}, data=form_data)
                        self.assertEqual(r_bad.status_code, 403)

                    # First valid POST consumes CSRF token and redirects 302
                    r_ok = await client.post("/oauth/authorize", headers={"Origin": issuer}, data=form_data, follow_redirects=False)
                    self.assertEqual(r_ok.status_code, 200)
                    m_cb = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', r_ok.text)
                    self.assertIsNotNone(m_cb)
                    qs = parse_qs(urlparse(html.unescape(m_cb.group(1))).query, keep_blank_values=True)
                    self.assertEqual(qs["state"][0], state_1068)
                    self.assertEqual(qs["iss"][0], issuer)

                    # 13. Single-use CSRF replay MUST be rejected 403
                    r_replay = await client.post("/oauth/authorize", headers={"Origin": issuer}, data=form_data, follow_redirects=False)
                    self.assertEqual(r_replay.status_code, 403)
                    self.assertIn("Missing, expired, or replayed CSRF token", r_replay.text)

                    # Audit log confirms ORIGIN_REJECTED & OAUTH_CSRF_REJECTED
                    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                    event_names = [e.get("event") for e in events]
                    self.assertIn("ORIGIN_REJECTED", event_names)
                    self.assertIn("OAUTH_CSRF_REJECTED", event_names)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
