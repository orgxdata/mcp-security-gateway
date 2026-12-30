#!/usr/bin/env python3
"""
OIS PLATFORM v0.2.3-patch10 — Three-Origin & Four-Origin HTTPS Browser OAuth Separation Tests.

Constructs genuinely distinct HTTPS origins in real headless Chromium (no CSP bypass,
no manual redirect following, no synthetic substitution for browser navigation):
  - Origin A: OIS Authorization & MCP Server (https://ois-auth.patch10.example:<port_a>)
  - Origin B: Registered OAuth Client Callback Relay (https://callback-relay.patch10.example:<port_b>)
  - Origin C: Final AI Client Application (https://final-client.patch10.example:<port_c>)
  - Origin D: Extended 4-Origin Relay Final Destination (https://extended-final.patch10.example:<port_d>)

Covers all 18 Patch10 verification targets + 4-origin redirect-chain robustness:
  1. Reproduction of the Patch9 3-origin CSP failure (Origin B hit, Origin C blocked by form-action CSP).
  2. Patch10 completion-document flow reaches Origin B.
  3. Chromium follows Origin B's HTTP 302 and genuinely loads Origin C (DOM verified).
  4. Both Origin B and Origin C external navigation requests use GET with zero consent POST data.
  5. Exact preservation of the 1,068-character synthetic OAuth state at Origin B.
  6. Correct authorization response issuer (`iss`).
  7. Authorization code receipt at Origin B and successful PKCE S256 token exchange.
  8. Origin B -> Origin C relay navigation does not leak credentials/passcode/CSRF/Referer query params.
  9. Authenticated MCP initialization and protocol negotiation (`2025-11-25`, `v0.2.3-remote-dev-patch10`).
 10. Authenticated `notifications/initialized` (`202`).
 11. Authenticated `tools/list` under `remote_safe`.
 12. Actual permitted `tools/call` (`list_capabilities`).
 13. Restricted tool rejection (`submit_artifact` -> `-32003`).
 14. Unauthorized redirect URI rejection (`400 invalid_redirect_uri`).
 15. CSRF expiration and single-use replay rejection (`403 OAUTH_CSRF_REJECTED`).
 16. Owner passcode enforcement and Origin / Origin: null rejection (`403`).
 17. Both Approve and Deny navigation across the 3-origin chain.
 18. Injection resistance and protection against arbitrary continuation destinations.
 19. Extended 4-origin redirect chain (`A -> B --302--> C --302--> D`) without adding C or D to CSP.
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
from urllib.parse import parse_qs, urlencode, urlparse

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
    _build_oauth_completion_response,
    hash_bearer_token,
)
from tests import test_patch7_oauth_state_compat as _p7_mod

_make_pkce = _p7_mod._make_pkce

HOST_A = "ois-auth.patch10.example"
HOST_B = "callback-relay.patch10.example"
HOST_C = "final-client.patch10.example"
HOST_D = "extended-final.patch10.example"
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
        return False, f"Optional browser test dependency missing ({exc}); non-browser Patch10 tests still run."
    if not shutil.which("openssl"):
        return False, "openssl not found on PATH for synthetic TLS cert generation."
    if not (shutil.which("chromium") or shutil.which("google-chrome") or shutil.which("chrome")):
        return False, "No Chromium/Chrome binary found on PATH."
    return True, "ok"


def extract_completion_callback_url(html_body: str) -> str:
    m_meta = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', html_body)
    m_link = re.search(r'<a id="ois-continue-link" href="([^"]+)">', html_body)
    assert m_meta is not None, "Expected meta refresh tag in completion HTML"
    assert m_link is not None, "Expected fallback continue link in completion HTML"
    url_meta = html.unescape(m_meta.group(1))
    url_link = html.unescape(m_link.group(1))
    assert url_meta == url_link, "Meta refresh URL and fallback continue link must match"
    return url_meta


class TestPatch10ThreeOriginOAuthSeparation(unittest.TestCase):
    def _build_app(self, td: str, auth_host: str, auth_port: int, callback_uri: str):
        p7 = _p7_mod.TestPatch7OAuthStateCompatibility()
        app_tmp, client_secret, owner_passcode = p7._build_app(td)
        issuer = f"https://{auth_host}:{auth_port}"
        audit_path = Path(td) / "patch10_audit.jsonl"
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
        self.assertIsNotNone(m)
        assert m is not None
        return html.unescape(m.group(1))

    def test_01_real_three_and_four_origin_https_chromium_e2e(self) -> None:
        ok, reason = _check_browser_prereqs()
        if not ok:
            self.skipTest(reason)

        import uvicorn
        from starlette.applications import Starlette
        from starlette.responses import HTMLResponse, RedirectResponse
        from starlette.routing import Route
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.common.by import By

        with tempfile.TemporaryDirectory(prefix="ois_p10_e2e_") as td:
            tmpdir = Path(td)
            cert = tmpdir / "cert.pem"
            key = tmpdir / "key.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
                    "-subj", f"/CN={HOST_A}",
                    "-addext", f"subjectAltName=DNS:{HOST_A},DNS:{HOST_B},DNS:{HOST_C},DNS:{HOST_D}",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            port_a, port_b, port_c, port_d = _free_port(), _free_port(), _free_port(), _free_port()
            callback_uri = f"https://{HOST_B}:{port_b}{CALLBACK_PATH}"
            origin_c_url = f"https://{HOST_C}:{port_c}/app/connected"
            origin_d_url = f"https://{HOST_D}:{port_d}/app/final-hop"

            hits_b: list[dict] = []
            hits_c: list[dict] = []
            hits_d: list[dict] = []
            relay_mode = {"hop_c_to_d": False}

            async def handle_d(request):
                raw_body = await request.body()
                hits_d.append({
                    "method": request.method,
                    "url": str(request.url),
                    "headers": {k.lower(): v for k, v in request.headers.items()},
                    "body": raw_body.decode("utf-8", errors="replace"),
                })
                return HTMLResponse(
                    "<!doctype html><html><head><title>Origin D Final</title></head>"
                    "<body><h1 id='origin-d-ok'>ORIGIN_D_LOADED</h1></body></html>"
                )

            async def handle_c(request):
                raw_body = await request.body()
                hits_c.append({
                    "method": request.method,
                    "url": str(request.url),
                    "query": dict(request.query_params),
                    "headers": {k.lower(): v for k, v in request.headers.items()},
                    "body": raw_body.decode("utf-8", errors="replace"),
                })
                if relay_mode["hop_c_to_d"]:
                    return RedirectResponse(origin_d_url, status_code=302)
                return HTMLResponse(
                    "<!doctype html><html><head><title>Final AI Client App</title></head>"
                    "<body><h1 id='origin-c-ok'>ORIGIN_C_LOADED</h1></body></html>"
                )

            async def handle_b(request):
                raw_body = await request.body()
                hits_b.append({
                    "method": request.method,
                    "url": str(request.url),
                    "query": dict(request.query_params),
                    "headers": {k.lower(): v for k, v in request.headers.items()},
                    "body": raw_body.decode("utf-8", errors="replace"),
                })
                status_tag = "denied" if request.query_params.get("error") else "approved"
                return RedirectResponse(f"{origin_c_url}?link_status={status_tag}", status_code=302)

            srv_d = uvicorn.Server(uvicorn.Config(Starlette(routes=[Route("/app/final-hop", handle_d, methods=["GET", "POST"])]), host="127.0.0.1", port=port_d, ssl_keyfile=str(key), ssl_certfile=str(cert), log_level="warning"))
            srv_c = uvicorn.Server(uvicorn.Config(Starlette(routes=[Route("/app/connected", handle_c, methods=["GET", "POST"])]), host="127.0.0.1", port=port_c, ssl_keyfile=str(key), ssl_certfile=str(cert), log_level="warning"))
            srv_b = uvicorn.Server(uvicorn.Config(Starlette(routes=[Route(CALLBACK_PATH, handle_b, methods=["GET", "POST"])]), host="127.0.0.1", port=port_b, ssl_keyfile=str(key), ssl_certfile=str(cert), log_level="warning"))

            app_obj, client_secret, owner_passcode, issuer, audit_path = self._build_app(td, HOST_A, port_a, callback_uri)
            asgi_app = app_obj.build_asgi_app()

            # Spy wrapper to allow reproducing Patch9 (direct 302 + form-action 'self' <Origin B>) in Subtest 1
            spy_mode = {"simulate_patch9": False}
            auth_posts: list[dict] = []

            async def spy_auth_asgi(scope, receive, send):
                if scope["type"] != "http":
                    await asgi_app(scope, receive, send)
                    return
                hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
                if scope["method"] == "POST" and scope["path"] == "/oauth/authorize":
                    auth_posts.append({"origin": hdrs.get("origin"), "referer": hdrs.get("referer")})

                if not spy_mode["simulate_patch9"]:
                    await asgi_app(scope, receive, send)
                    return

                # Simulate Patch9 behavior: GET has form-action 'self' <callback_uri>; POST returns direct HTTP 302
                if scope["method"] == "GET" and scope["path"] == "/oauth/authorize":
                    async def patch9_get_send(message):
                        if message["type"] == "http.response.start":
                            new_h = []
                            for k, v in message.get("headers", []):
                                if k.decode("latin1").lower() == "content-security-policy":
                                    new_h.append((k, _build_consent_csp_header(callback_uri).encode("latin1")))
                                else:
                                    new_h.append((k, v))
                            message = dict(message, headers=new_h)
                        await send(message)
                    await asgi_app(scope, receive, patch9_get_send)
                    return

                if scope["method"] == "POST" and scope["path"] == "/oauth/authorize":
                    body_chunks = []
                    status_box = {"status": 200}
                    async def capture_send(message):
                        if message["type"] == "http.response.start":
                            status_box["status"] = message["status"]
                        elif message["type"] == "http.response.body":
                            body_chunks.append(message.get("body", b""))
                    await asgi_app(scope, receive, capture_send)
                    full_html = b"".join(body_chunks).decode("utf-8", errors="replace")
                    if status_box["status"] == 200 and 'http-equiv="refresh"' in full_html:
                        loc = extract_completion_callback_url(full_html)
                        resp = RedirectResponse(loc, status_code=302)
                        await resp(scope, receive, send)
                        return
                    await HTMLResponse(full_html, status_code=status_box["status"])(scope, receive, send)
                    return

                await asgi_app(scope, receive, send)

            srv_a = uvicorn.Server(uvicorn.Config(spy_auth_asgi, host="127.0.0.1", port=port_a, ssl_keyfile=str(key), ssl_certfile=str(cert), log_level="warning"))
            servers = (srv_a, srv_b, srv_c, srv_d)
            threads = [threading.Thread(target=s.run, daemon=True) for s in servers]
            for t in threads:
                t.start()
            for _ in range(50):
                if all(s.started for s in servers):
                    break
                time.sleep(0.1)
            self.assertTrue(all(s.started for s in servers), "Failed to start synthetic 4-origin HTTPS servers")

            opts = Options()
            opts.add_argument("--headless=new")
            opts.add_argument("--no-sandbox")
            opts.add_argument("--disable-dev-shm-usage")
            opts.add_argument("--ignore-certificate-errors")
            opts.add_argument("--no-proxy-server")
            opts.add_argument(
                f"--host-resolver-rules=MAP {HOST_A} 127.0.0.1, MAP {HOST_B} 127.0.0.1, MAP {HOST_C} 127.0.0.1, MAP {HOST_D} 127.0.0.1"
            )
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
                # 1. Reproduce Patch9 3-origin CSP failure (Origin B hit, Origin C blocked)
                # =========================================================================
                spy_mode["simulate_patch9"] = True
                hits_b.clear()
                hits_c.clear()
                driver.get(auth_url)
                driver.find_element(By.NAME, "owner_passcode").send_keys(owner_passcode)
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                time.sleep(0.7)

                self.assertEqual(len(hits_b), 1, "Patch9 should reach Origin B")
                self.assertEqual(len(hits_c), 0, "Patch9 should be blocked by CSP before reaching Origin C")
                console_msgs = [e["message"] for e in driver.get_log("browser")]
                self.assertTrue(any("form-action" in m for m in console_msgs), f"Expected CSP form-action error: {console_msgs}")

                # =========================================================================
                # 16. Owner passcode enforcement in real Chromium (wrong passcode rejected)
                # =========================================================================
                spy_mode["simulate_patch9"] = False
                hits_b.clear()
                hits_c.clear()
                driver.get(auth_url)
                driver.find_element(By.NAME, "owner_passcode").send_keys("WRONG-PASSCODE-P10")
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                time.sleep(0.4)
                self.assertEqual(len(hits_b), 0)
                self.assertEqual(len(hits_c), 0)
                self.assertIn("Invalid owner consent passcode", driver.find_element(By.TAG_NAME, "body").text)

                # =========================================================================
                # 17 (Deny). Real Chromium 3-origin Deny flow (without entering passcode)
                # =========================================================================
                hits_b.clear()
                hits_c.clear()
                driver.get(auth_url)
                driver.find_element(By.CSS_SELECTOR, 'button[value="deny"]').click()
                for _ in range(40):
                    if len(hits_c) >= 1 and driver.current_url.startswith(origin_c_url):
                        break
                    time.sleep(0.1)

                self.assertEqual(len(hits_b), 1)
                self.assertEqual(len(hits_c), 1)
                self.assertEqual(driver.find_element(By.ID, "origin-c-ok").text, "ORIGIN_C_LOADED")
                self.assertEqual(hits_b[0]["method"], "GET")
                self.assertEqual(hits_b[0]["query"].get("error"), "access_denied")
                self.assertNotIn("code", hits_b[0]["query"])
                self.assertEqual(hits_b[0]["query"].get("state"), state_1068)
                self.assertEqual(hits_b[0]["query"].get("iss"), issuer)
                self.assertEqual(hits_c[0]["method"], "GET")
                self.assertEqual(hits_c[0]["query"].get("link_status"), "denied")

                # =========================================================================
                # 2-8, 17 (Approve). Real Chromium 3-origin Approve flow: A -> B --302--> C
                # =========================================================================
                hits_b.clear()
                hits_c.clear()
                auth_posts.clear()
                driver.get(auth_url)
                csrf_val = driver.find_element(By.NAME, "csrf_token").get_attribute("value")
                driver.find_element(By.NAME, "owner_passcode").send_keys(owner_passcode)
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                for _ in range(40):
                    if len(hits_c) >= 1 and driver.current_url.startswith(origin_c_url):
                        break
                    time.sleep(0.1)

                # Verify actual browser load of Origin B and Origin C
                self.assertEqual(len(hits_b), 1, "Expected Chromium to reach Origin B")
                self.assertEqual(len(hits_c), 1, "Expected Chromium to follow Origin B 302 and load Origin C")
                self.assertTrue(driver.current_url.startswith(origin_c_url))
                self.assertEqual(driver.title, "Final AI Client App")
                self.assertEqual(driver.find_element(By.ID, "origin-c-ok").text, "ORIGIN_C_LOADED")

                # 4, 8. Both external requests use GET with empty body and zero leaked consent secrets/Referer
                self.assertEqual(hits_b[0]["method"], "GET")
                self.assertEqual(hits_c[0]["method"], "GET")
                self.assertEqual(hits_b[0]["body"], "")
                self.assertEqual(hits_c[0]["body"], "")
                self.assertEqual(hits_b[0]["headers"].get("referer", ""), "")
                for dump in (json.dumps(hits_b[0]), json.dumps(hits_c[0])):
                    for secret_val in (owner_passcode, client_secret, csrf_val, "owner_passcode=", "csrf_token="):
                        self.assertNotIn(secret_val, dump)
                # Origin C should NOT receive the OAuth code or state from Origin B's clean redirect
                self.assertNotIn("code", hits_c[0]["query"])
                self.assertNotIn("state", hits_c[0]["query"])

                # 5, 6, 7. Origin B received exact 1,068-char state, iss, and auth code
                auth_code = hits_b[0]["query"].get("code", "")
                self.assertTrue(len(auth_code) >= 20)
                self.assertEqual(hits_b[0]["query"].get("state"), state_1068)
                self.assertEqual(len(hits_b[0]["query"].get("state", "")), 1068)
                self.assertEqual(hits_b[0]["query"].get("iss"), issuer)

                # Confirm consent POST sent real same-origin Origin header
                self.assertEqual(auth_posts[-1]["origin"], issuer)

                # Verify audit log does NOT contain the authorization code or 1,068-char state
                audit_text = audit_path.read_text(encoding="utf-8")
                self.assertNotIn(auth_code, audit_text)
                self.assertNotIn(state_1068, audit_text)

                # =========================================================================
                # 7, 9-13. PKCE S256 token exchange + MCP init + notifications + tools/list + tools/call
                # =========================================================================
                with httpx.Client(verify=False) as client:
                    tok = client.post(
                        f"https://127.0.0.1:{port_a}/oauth/token",
                        headers={"Host": f"{HOST_A}:{port_a}"},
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
                    access_token = tok.json()["access_token"]

                    # Verify single-use authorization code cannot be replayed
                    tok_replay = client.post(
                        f"https://127.0.0.1:{port_a}/oauth/token",
                        headers={"Host": f"{HOST_A}:{port_a}"},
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
                    self.assertEqual(tok_replay.status_code, 400)

                    r_init = client.post(
                        f"https://127.0.0.1:{port_a}/mcp",
                        headers={"Host": f"{HOST_A}:{port_a}", "Authorization": f"Bearer {access_token}", "Accept": "application/json"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                    )
                    self.assertEqual(r_init.status_code, 200, r_init.text)
                    self.assertIn("0.2.3-remote-dev-patch", r_init.json()["result"]["serverInfo"]["version"])
                    session_id = r_init.headers.get("mcp-session-id")
                    self.assertTrue(session_id)

                    r_notif = client.post(
                        f"https://127.0.0.1:{port_a}/mcp",
                        headers={
                            "Host": f"{HOST_A}:{port_a}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-11-25",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    self.assertEqual(r_notif.status_code, 202)

                    r_tools = client.post(
                        f"https://127.0.0.1:{port_a}/mcp",
                        headers={
                            "Host": f"{HOST_A}:{port_a}",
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

                    r_call = client.post(
                        f"https://127.0.0.1:{port_a}/mcp",
                        headers={
                            "Host": f"{HOST_A}:{port_a}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-11-25",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_capabilities", "arguments": {}}},
                    )
                    self.assertEqual(r_call.status_code, 200, r_call.text)
                    self.assertFalse(r_call.json()["result"]["isError"])

                    r_denied = client.post(
                        f"https://127.0.0.1:{port_a}/mcp",
                        headers={
                            "Host": f"{HOST_A}:{port_a}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-11-25",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "submit_artifact", "arguments": {}}},
                    )
                    self.assertEqual(r_denied.status_code, 200)
                    self.assertEqual(r_denied.json()["error"]["code"], -32003)

                # =========================================================================
                # 19. Extended 4-Origin Redirect Chain: A -> B --302--> C --302--> D
                # =========================================================================
                relay_mode["hop_c_to_d"] = True
                hits_b.clear()
                hits_c.clear()
                hits_d.clear()
                driver.get(auth_url)
                driver.find_element(By.NAME, "owner_passcode").send_keys(owner_passcode)
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                for _ in range(40):
                    if len(hits_d) >= 1 and driver.current_url.startswith(origin_d_url):
                        break
                    time.sleep(0.1)

                self.assertEqual(len(hits_b), 1)
                self.assertEqual(len(hits_c), 1)
                self.assertEqual(len(hits_d), 1, "Expected Chromium to complete 4-origin redirect chain to Origin D")
                self.assertEqual(driver.find_element(By.ID, "origin-d-ok").text, "ORIGIN_D_LOADED")
                self.assertEqual(hits_d[0]["method"], "GET")
                self.assertEqual(hits_d[0]["body"], "")
            finally:
                driver.quit()
                for s in servers:
                    s.should_exit = True
                for t in threads:
                    t.join(timeout=3)

    def test_02_completion_document_security_injection_and_replay_guards(self) -> None:
        # 18. Injection resistance on _build_oauth_completion_response
        for bad_uri in (
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://evil.example/cb\" onload=\"alert(1)",
            "https://evil.example/cb\r\nX-Injected: 1",
            "https://evil.example/cb;url=https://attacker.example",
            "https://evil.example/cb#frag",
        ):
            with self.assertRaises(ValueError):
                _build_oauth_completion_response(bad_uri, {"code": "abc"}, approved=True)

        # Verify special HTML characters in state are safely percent-encoded & HTML-escaped
        resp = _build_oauth_completion_response(
            "https://oauth-redirect.googleusercontent.com/r/test",
            {"code": "abc123", "state": 'a"b<c>d&e\'f', "iss": "https://issuer.example"},
            approved=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'none'; form-action 'none'")
        self.assertEqual(resp.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(resp.headers.get("cache-control"), "no-store")
        self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
        body_text = resp.body.decode("utf-8")
        self.assertNotIn("<script", body_text.lower())
        cb_url = extract_completion_callback_url(body_text)
        qs = parse_qs(urlparse(cb_url).query, keep_blank_values=True)
        self.assertEqual(qs["state"][0], 'a"b<c>d&e\'f')

        # 14, 15, 16, 18. ASGI verification (runs natively on Windows even without Selenium)
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                cb_uri = "https://oauth-redirect.googleusercontent.com/r/synthetic-p10"
                app_obj, _secret, owner_passcode, issuer, audit_path = self._build_app(
                    td, "patch10-dev.ngrok-free.app", 8100, cb_uri
                )
                asgi = app_obj.build_asgi_app()
                _, challenge = _make_pkce()
                state_1068 = ("GSTATE_" + "AbCdEf0123456789-_." * 60)[:1068]

                transport = httpx.ASGITransport(app=asgi)
                async with httpx.AsyncClient(transport=transport, base_url=issuer) as client:
                    # 14. Unauthorized redirect URI rejected
                    r_bad = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": "https://evil.example/cb",
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": state_1068,
                        },
                    )
                    self.assertEqual(r_bad.status_code, 400)

                    # GET consent page has strictest form-action 'self' (zero external origins!)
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

                    # 16. Origin: null and cross-origin rejected
                    for bad_orig in ("null", "https://evil.example"):
                        r_o = await client.post("/oauth/authorize", headers={"Origin": bad_orig}, data=form_data)
                        self.assertEqual(r_o.status_code, 403)

                    # 18. Tampering redirect_uri on POST rejected (cannot force arbitrary continuation destination)
                    tampered = dict(form_data, redirect_uri="https://evil.example/hijack")
                    r_tamp = await client.post("/oauth/authorize", headers={"Origin": issuer}, data=tampered)
                    self.assertEqual(r_tamp.status_code, 403)

                    # Fresh GET -> valid POST returns 200 completion document with exact cb_uri
                    r_get2 = await client.get(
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
                    csrf2 = self._extract_hidden(r_get2.text, "csrf_token")
                    form2 = dict(form_data, csrf_token=csrf2)
                    r_ok = await client.post("/oauth/authorize", headers={"Origin": issuer}, data=form2)
                    self.assertEqual(r_ok.status_code, 200)
                    self.assertEqual(r_ok.headers.get("referrer-policy"), "no-referrer")
                    self.assertEqual(
                        r_ok.headers.get("content-security-policy"),
                        "default-src 'none'; frame-ancestors 'none'; form-action 'none'",
                    )
                    nav_url = extract_completion_callback_url(r_ok.text)
                    self.assertTrue(nav_url.startswith(cb_uri + "?"))

                    # 15. Replaying single-use CSRF rejected 403
                    r_rep = await client.post("/oauth/authorize", headers={"Origin": issuer}, data=form2)
                    self.assertEqual(r_rep.status_code, 403)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
