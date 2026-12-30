#!/usr/bin/env python3
"""
OIS PLATFORM v0.2.3-patch8 — Browser OAuth Consent Compatibility & Security Regression Tests.

Covers all 11 Patch8 verification targets:
  1. Real-browser reproduction of the Patch7 failure (Referrer-Policy: no-referrer -> Origin: null -> 403 ORIGIN_REJECTED).
  2. Real-browser verification of browser-generated Origin header (https://<host>:<port>).
  3. Successful same-origin <form method="POST"> submission after Referrer-Policy: strict-origin fix.
  4. Correct owner consent passcode enforcement (wrong passcode rejected 403).
  5. Continued rejection of malicious cross-origin Origin headers.
  6. Continued rejection of Origin: null.
  7. Continued CSRF token validation.
  8. Exact preservation of the 1,068-character OAuth state.
  9. Successful 302 authorization redirect and PKCE S256 token exchange.
 10. Absence of sensitive authorization query parameters (state, code_challenge, client_id, redirect_uri) in Referer headers.
 11. Continued enforcement of the remote_safe profile.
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

from ois_mcp_http_server import OISStreamableHTTPMCPApp, RemoteServerConfig, hash_bearer_token
from tests import test_patch7_oauth_state_compat as _p7_mod
_make_pkce = _p7_mod._make_pkce

GEMINI_SYNTHETIC_REDIRECT = "https://gemini.google.com/oauth/callback"
TEST_HTTPS_HOST = "ois-patch8-test.example"


def _check_browser_test_prereqs() -> tuple[bool, str]:
    try:
        import selenium  # noqa: F401
        import uvicorn  # noqa: F401
    except Exception as exc:
        return False, f"Optional browser test dependency missing ({exc}); non-browser Patch8 tests still run."
    if not shutil.which("openssl"):
        return False, "openssl not found on PATH for synthetic TLS cert generation."
    if not (shutil.which("chromium") or shutil.which("google-chrome") or shutil.which("chrome")):
        return False, "No Chromium/Chrome binary found on PATH."
    return True, "ok"


class TestPatch8BrowserOAuthConsent(unittest.TestCase):
    def _build_app(self, td: str, host: str = "patch8-dev.ngrok-free.app", port: int = 8098, use_port_in_issuer: bool = False):
        p7 = _p7_mod.TestPatch7OAuthStateCompatibility()
        app_tmp, client_secret, owner_passcode = p7._build_app(td)
        issuer = f"https://{host}:{port}" if use_port_in_issuer else f"https://{host}"
        host_header = f"{host}:{port}" if use_port_in_issuer else host
        audit_path = Path(td) / "patch8_audit.jsonl"
        cfg = RemoteServerConfig(
            host="127.0.0.1",
            port=port,
            profile="remote_safe",
            allowed_hosts={f"127.0.0.1:{port}", host_header},
            oauth_issuer_url=issuer,
            oauth_client_id="ois-remote-dev-client",
            oauth_client_secret_sha256=hash_bearer_token(client_secret),
            oauth_owner_passcode_sha256=hash_bearer_token(owner_passcode),
            oauth_exact_redirect_uris=frozenset({GEMINI_SYNTHETIC_REDIRECT}),
            audit_log_path=audit_path,
        )
        return OISStreamableHTTPMCPApp(app_tmp.adapter, cfg), client_secret, owner_passcode, issuer, audit_path

    def _extract_hidden_field(self, body: str, name: str) -> str:
        m = re.search(rf'<input type="hidden" name="{re.escape(name)}" value="([^"]*)">', body)
        self.assertIsNotNone(m, f"Hidden input '{name}' not found in consent HTML")
        assert m is not None
        return html.unescape(m.group(1))

    def test_01_real_browser_repro_patch7_and_verify_patch8_full_flow(self) -> None:
        ok, reason = _check_browser_test_prereqs()
        if not ok:
            self.skipTest(reason)

        import uvicorn
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.common.by import By

        with tempfile.TemporaryDirectory(prefix="ois_p8_browser_") as td:
            tmpdir = Path(td)
            cert = tmpdir / "cert.pem"
            key = tmpdir / "key.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
                    "-subj", f"/CN={TEST_HTTPS_HOST}",
                    "-addext", f"subjectAltName=DNS:{TEST_HTTPS_HOST}",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()

            app_obj, client_secret, owner_passcode, issuer, audit_path = self._build_app(
                td, host=TEST_HTTPS_HOST, port=port, use_port_in_issuer=True
            )
            asgi_app = app_obj.build_asgi_app()

            state = {"force_patch7_no_referrer": False}
            captured_requests: list[dict] = []
            captured_responses: list[dict] = []

            async def spy_asgi(scope, receive, send):
                if scope["type"] != "http":
                    await asgi_app(scope, receive, send)
                    return

                hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
                req_rec = {
                    "method": scope["method"],
                    "path": scope["path"],
                    "origin": hdrs.get("origin"),
                    "referer": hdrs.get("referer"),
                    "sec_fetch_site": hdrs.get("sec-fetch-site"),
                    "sec_fetch_mode": hdrs.get("sec-fetch-mode"),
                }
                captured_requests.append(req_rec)

                async def wrapped_send(message):
                    if message["type"] == "http.response.start":
                        raw_headers = list(message.get("headers", []))
                        if state["force_patch7_no_referrer"] and scope["method"] == "GET" and scope["path"] == "/oauth/authorize":
                            new_headers = []
                            for k, v in raw_headers:
                                if k.decode("latin1").lower() == "referrer-policy":
                                    new_headers.append((k, b"no-referrer"))
                                else:
                                    new_headers.append((k, v))
                            message = dict(message, headers=new_headers)
                            raw_headers = new_headers
                        resp_hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in raw_headers}
                        captured_responses.append({
                            "method": scope["method"],
                            "path": scope["path"],
                            "status": message["status"],
                            "location": resp_hdrs.get("location"),
                            "referrer_policy": resp_hdrs.get("referrer-policy"),
                            "body": b"",
                        })
                    elif message["type"] == "http.response.body" and captured_responses:
                        captured_responses[-1]["body"] += message.get("body", b"")
                    await send(message)

                await asgi_app(scope, receive, wrapped_send)

            config = uvicorn.Config(
                spy_asgi, host="127.0.0.1", port=port,
                ssl_keyfile=str(key), ssl_certfile=str(cert), log_level="warning"
            )
            server = uvicorn.Server(config)
            t = threading.Thread(target=server.run, daemon=True)
            t.start()
            for _ in range(50):
                if server.started:
                    break
                time.sleep(0.1)
            self.assertTrue(server.started, "Synthetic HTTPS test server failed to start")

            opts = Options()
            opts.add_argument("--headless=new")
            opts.add_argument("--no-sandbox")
            opts.add_argument("--disable-dev-shm-usage")
            opts.add_argument("--ignore-certificate-errors")
            opts.add_argument("--no-proxy-server")
            opts.add_argument(f"--host-resolver-rules=MAP {TEST_HTTPS_HOST} 127.0.0.1")

            driver = webdriver.Chrome(options=opts)
            try:
                verifier, challenge = _make_pkce()
                state_1068 = ("GSTATE_" + "AbCdEf0123456789-_." * 60)[:1068]
                self.assertEqual(len(state_1068), 1068)
                auth_url = (
                    f"{issuer}/oauth/authorize?response_type=code"
                    f"&client_id=ois-remote-dev-client"
                    f"&redirect_uri={GEMINI_SYNTHETIC_REDIRECT}"
                    f"&code_challenge={challenge}"
                    f"&code_challenge_method=S256"
                    f"&resource={issuer}/mcp"
                    f"&state={state_1068}"
                )

                # --- Subtest A: Reproduce Patch7 failure (Referrer-Policy: no-referrer -> Origin: null -> 403) ---
                state["force_patch7_no_referrer"] = True
                captured_requests.clear()
                captured_responses.clear()
                driver.get(auth_url)
                driver.find_element(By.NAME, "owner_passcode").send_keys(owner_passcode)
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                time.sleep(0.4)

                p7_posts = [r for r in captured_requests if r["method"] == "POST" and r["path"] == "/oauth/authorize"]
                p7_resps = [r for r in captured_responses if r["method"] == "POST" and r["path"] == "/oauth/authorize"]
                self.assertEqual(len(p7_posts), 1)
                self.assertEqual(p7_posts[0]["origin"], "null", "Expected Chromium to send Origin: null under no-referrer")
                self.assertEqual(p7_resps[0]["status"], 403)
                self.assertIn("Forbidden: untrusted Origin header.", driver.find_element(By.TAG_NAME, "body").text)

                # --- Subtest B: Patch8 (Referrer-Policy: strict-origin) with WRONG passcode -> 403 access_denied ---
                state["force_patch7_no_referrer"] = False
                captured_requests.clear()
                captured_responses.clear()
                driver.get(auth_url)
                driver.find_element(By.NAME, "owner_passcode").send_keys("WRONG-PASSCODE-999")
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                time.sleep(0.4)

                wrong_posts = [r for r in captured_requests if r["method"] == "POST" and r["path"] == "/oauth/authorize"]
                wrong_resps = [r for r in captured_responses if r["method"] == "POST" and r["path"] == "/oauth/authorize"]
                self.assertEqual(len(wrong_posts), 1)
                self.assertEqual(wrong_posts[0]["origin"], issuer)
                self.assertEqual(wrong_posts[0]["referer"], f"{issuer}/")
                self.assertEqual(wrong_resps[0]["status"], 403)
                self.assertIn("Invalid owner consent passcode", driver.find_element(By.TAG_NAME, "body").text)

                # --- Subtest C: Patch8 (Referrer-Policy: strict-origin) with VALID passcode -> 302 + token exchange ---
                captured_requests.clear()
                captured_responses.clear()
                driver.get(auth_url)
                get_resps = [r for r in captured_responses if r["method"] == "GET" and r["path"] == "/oauth/authorize"]
                self.assertEqual(get_resps[0]["referrer_policy"], "strict-origin")

                driver.find_element(By.NAME, "owner_passcode").send_keys(owner_passcode)
                driver.find_element(By.CSS_SELECTOR, 'button[value="approve"]').click()
                time.sleep(0.5)

                ok_posts = [r for r in captured_requests if r["method"] == "POST" and r["path"] == "/oauth/authorize"]
                ok_resps = [r for r in captured_responses if r["method"] == "POST" and r["path"] == "/oauth/authorize"]
                self.assertEqual(len(ok_posts), 1)
                # Real browser-generated Origin header matches issuer
                self.assertEqual(ok_posts[0]["origin"], issuer)
                self.assertEqual(ok_posts[0]["sec_fetch_site"], "same-origin")
                # Referer MUST contain ONLY the origin (no path, no state, no code_challenge, no client_id)
                post_referer = ok_posts[0]["referer"] or ""
                self.assertEqual(post_referer, f"{issuer}/")
                for sensitive in ("?", "state=", "code_challenge=", "client_id=", "redirect_uri=", state_1068[:20]):
                    self.assertNotIn(sensitive, post_referer)

                # Server issued Patch10 200 completion document with exact 1,068-char state and auth code
                self.assertEqual(ok_resps[0]["status"], 200)
                m_loc = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', ok_resps[0]["body"].decode("utf-8", errors="replace"))
                location = html.unescape(m_loc.group(1)) if m_loc else None
                self.assertIsNotNone(location)
                assert location is not None
                parsed = urlparse(location)
                self.assertEqual(f"{parsed.scheme}://{parsed.netloc}{parsed.path}", GEMINI_SYNTHETIC_REDIRECT)
                qs = parse_qs(parsed.query, keep_blank_values=True)
                self.assertEqual(qs["state"][0], state_1068)
                self.assertEqual(len(qs["state"][0]), 1068)
                self.assertEqual(qs["iss"][0], issuer)
                auth_code = qs["code"][0]

                # Exchange auth code via /oauth/token over synthetic HTTPS and call /mcp (remote_safe)
                with httpx.Client(verify=False) as client:
                    tok = client.post(
                        f"https://127.0.0.1:{port}/oauth/token",
                        headers={"Host": f"{TEST_HTTPS_HOST}:{port}"},
                        data={
                            "grant_type": "authorization_code",
                            "code": auth_code,
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "client_id": "ois-remote-dev-client",
                            "client_secret": client_secret,
                            "code_verifier": verifier,
                            "resource": f"{issuer}/mcp",
                        },
                    )
                    self.assertEqual(tok.status_code, 200, tok.text)
                    access_token = tok.json()["access_token"]

                    r_init = client.post(
                        f"https://127.0.0.1:{port}/mcp",
                        headers={
                            "Host": f"{TEST_HTTPS_HOST}:{port}",
                            "Authorization": f"Bearer {access_token}",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                    )
                    self.assertEqual(r_init.status_code, 200)
                    self.assertIn("0.2.3-remote-dev-patch", r_init.json()["result"]["serverInfo"]["version"])
                    session_id = r_init.headers.get("mcp-session-id")
                    self.assertTrue(session_id, "Expected Mcp-Session-Id from initialize")

                    r_notif = client.post(
                        f"https://127.0.0.1:{port}/mcp",
                        headers={
                            "Host": f"{TEST_HTTPS_HOST}:{port}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-03-26",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    self.assertIn(r_notif.status_code, (200, 202), r_notif.text)

                    r_tools = client.post(
                        f"https://127.0.0.1:{port}/mcp",
                        headers={
                            "Host": f"{TEST_HTTPS_HOST}:{port}",
                            "Authorization": f"Bearer {access_token}",
                            "Mcp-Session-Id": session_id,
                            "MCP-Protocol-Version": "2025-03-26",
                            "Accept": "application/json",
                        },
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    )
                    self.assertEqual(r_tools.status_code, 200, r_tools.text)
                    tool_names = {tool["name"] for tool in r_tools.json()["result"]["tools"]}
                    self.assertIn("list_capabilities", tool_names)
                    self.assertNotIn("execute_script", tool_names)
                    self.assertNotIn("write_file", tool_names)
            finally:
                driver.quit()
                server.should_exit = True
                t.join(timeout=3)

    def test_02_origin_null_and_cross_origin_still_rejected(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, _secret, owner_passcode, issuer, audit_path = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                _, challenge = _make_pkce()
                state_1068 = ("GSTATE_" + "AbCdEf0123456789-_." * 60)[:1068]

                transport = httpx.ASGITransport(app=asgi)
                async with httpx.AsyncClient(transport=transport, base_url=issuer) as client:
                    r_get = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "resource": f"{issuer}/mcp",
                            "state": state_1068,
                        },
                    )
                    self.assertEqual(r_get.status_code, 200)
                    # Verify all consent HTML security headers
                    self.assertEqual(r_get.headers.get("referrer-policy"), "strict-origin")
                    self.assertEqual(r_get.headers.get("cache-control"), "no-store")
                    self.assertEqual(r_get.headers.get("pragma"), "no-cache")
                    self.assertEqual(r_get.headers.get("x-frame-options"), "DENY")
                    self.assertEqual(r_get.headers.get("x-content-type-options"), "nosniff")
                    self.assertIn("form-action 'self'", r_get.headers.get("content-security-policy", ""))

                    csrf = self._extract_hidden_field(r_get.text, "csrf_token")
                    form_data = {
                        "csrf_token": csrf,
                        "client_id": "ois-remote-dev-client",
                        "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                        "code_challenge": challenge,
                        "state": state_1068,
                        "owner_passcode": owner_passcode,
                        "decision": "approve",
                    }

                    # Origin: null MUST remain rejected
                    r_null = await client.post("/oauth/authorize", headers={"Origin": "null"}, data=form_data)
                    self.assertEqual(r_null.status_code, 403)
                    self.assertIn("untrusted Origin header", r_null.text)

                    # Malicious cross-origin Origin MUST remain rejected
                    r_evil = await client.post("/oauth/authorize", headers={"Origin": "https://evil.example"}, data=form_data)
                    self.assertEqual(r_evil.status_code, 403)
                    self.assertIn("untrusted Origin header", r_evil.text)

                    # Audit log records both ORIGIN_REJECTED events
                    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                    rejected_origins = [e.get("origin") for e in events if e.get("event") == "ORIGIN_REJECTED"]
                    self.assertIn("null", rejected_origins)
                    self.assertIn("https://evil.example", rejected_origins)

        asyncio.run(_run())

    def test_03_csrf_and_passcode_enforced_with_trusted_origin(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                app_obj, _secret, owner_passcode, issuer, _audit = self._build_app(td)
                asgi = app_obj.build_asgi_app()
                _, challenge = _make_pkce()
                state_1068 = ("GSTATE_" + "AbCdEf0123456789-_." * 60)[:1068]

                transport = httpx.ASGITransport(app=asgi)
                async with httpx.AsyncClient(transport=transport, base_url=issuer) as client:
                    r_get = await client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "resource": f"{issuer}/mcp",
                            "state": state_1068,
                        },
                    )
                    self.assertEqual(r_get.status_code, 200)
                    csrf = self._extract_hidden_field(r_get.text, "csrf_token")

                    # Invalid CSRF token MUST remain rejected even with trusted Origin
                    r_bad_csrf = await client.post(
                        "/oauth/authorize",
                        headers={"Origin": issuer},
                        data={
                            "csrf_token": "tampered-csrf-token",
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_challenge": challenge,
                            "state": state_1068,
                            "owner_passcode": owner_passcode,
                            "decision": "approve",
                        },
                    )
                    self.assertEqual(r_bad_csrf.status_code, 403)

                    # Valid same-origin Origin + valid CSRF + valid passcode succeeds with exact 1,068-char state
                    r_ok = await client.post(
                        "/oauth/authorize",
                        headers={"Origin": issuer},
                        data={
                            "csrf_token": csrf,
                            "client_id": "ois-remote-dev-client",
                            "redirect_uri": GEMINI_SYNTHETIC_REDIRECT,
                            "code_challenge": challenge,
                            "state": state_1068,
                            "owner_passcode": owner_passcode,
                            "decision": "approve",
                        },
                        follow_redirects=False,
                    )
                    self.assertEqual(r_ok.status_code, 200)
                    m_cb = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', r_ok.text)
                    self.assertIsNotNone(m_cb)
                    qs = parse_qs(urlparse(html.unescape(m_cb.group(1))).query, keep_blank_values=True)
                    self.assertEqual(qs["state"][0], state_1068)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
