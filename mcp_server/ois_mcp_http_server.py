#!/usr/bin/env python3
"""
OIS PLATFORM — Public-Exposure Hardened MCP Streamable HTTP Server (v0.2.3-patch11).

Hardening added in v0.2.3-patch2:
  1. Exact registered OAuth redirect URI enforcement when publicly exposed (non-loopback issuer).
  2. Host and appropriate Origin validation across ALL OAuth, discovery, health, and MCP endpoints.
  3. OAuth endpoint rate limiting, owner-passcode failure lockout/throttling, and bounded ephemeral state.
  4. Streaming bounded request body limits enforced BEFORE excessive buffering (both /mcp and /oauth/*).
  5. Strict positive `remote_safe` tool allowlist enforcement on direct `tools/call` requests.
  6. Resource access authorization and cross-credential isolation verification.
  7. Bounded in-memory (`deque`) and on-disk (rotating max-byte) audit storage with expanded secret redaction.
  8. OAuth scope validation, RFC 8707 `resource` binding, RFC 9207 `iss` parameter, and
     credential-fingerprint-bound MCP session isolation.
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import html
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
MCP_DIR = Path(__file__).resolve().parent
for p in (str(SRC_DIR), str(MCP_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from ois_exec_core import (
    LocalMCPAdapter,
    TrustedHostAuthContext,
    redact_secrets,
    scrub_internal_paths,
)
from ois_mcp_stdio_server import (
    DEFAULT_PROTOCOL_VERSION,
    SERVER_NAME,
    SERVER_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
)


SAFE_NON_DESTRUCTIVE_TOOLS = frozenset({
    "list_capabilities",
    "describe_capability",
    "create_execution_plan",
    "get_deliverable_contract",
    "get_compiled_instructions",
    "get_execution_stage",
    "get_artifact_manifest",
    "get_artifact_content",
    "get_validation_results",
    "get_execution_receipt",
    "process_dataset",
    "get_data_summary",
    "get_data_exceptions",
    "get_record_details",
})

MUTATING_OR_PERSISTENT_TOOLS = frozenset({
    "compile_assignment",
    "submit_artifact",
    "validate_artifact",
    "check_completion",
})

SAFE_OAUTH_SCOPES = frozenset({"ois:read", "ois:plan", "ois:data"})
FULL_OAUTH_SCOPES = frozenset({"ois:read", "ois:compile", "ois:plan", "ois:submit", "ois:validate", "ois:data"})

PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")

EXTRA_SECRET_PATTERNS = [
    re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-\.=]{8,}"),
    re.compile(r"(?i)basic\s+[A-Za-z0-9+/=]{8,}"),
    re.compile(r"(?i)(client_secret|owner_passcode|code_verifier|access_token|refresh_token|csrf_token)\s*[:=]\s*[^\s&\"',}]+"),
]


class BodyTooLargeError(Exception):
    pass


def is_loopback_url(url: str | None) -> bool:
    if not url:
        return True
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _extract_origin(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _parse_auth_header(auth_header: str) -> tuple[str, str, str]:
    """
    Parse an HTTP Authorization header per RFC 9110 §11.1.
    Returns (scheme_lower, credential_verbatim, scheme_category).
    Scheme matching is case-insensitive; credential value remains strictly case-sensitive.
    """
    stripped = (auth_header or "").strip()
    if not stripped:
        return "", "", "none"
    parts = stripped.split(None, 1)
    scheme_lower = parts[0].lower()
    credential = parts[1].strip() if len(parts) == 2 else ""
    if scheme_lower == "bearer":
        category = "bearer"
    elif scheme_lower == "basic":
        category = "basic"
    else:
        category = "other"
    return scheme_lower, credential, category


def _build_consent_csp_header(redirect_uri: str) -> str:
    """
    Build a strict Content-Security-Policy header for the OAuth consent page.
    Permits form submission to 'self' and cross-origin redirect navigation ONLY
    to the exact validated redirect_uri (scheme + host + optional port + path,
    without query/fragment), preventing CSP header injection and wildcards.
    """
    if not redirect_uri or any(
        ch in redirect_uri for ch in (" ", "\t", "\r", "\n", ";", ",", "'", '"', "*")
    ) or any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in redirect_uri):
        raise ValueError("Unsafe characters in redirect_uri for CSP form-action.")
    parsed = urlparse(redirect_uri)
    scheme = (parsed.scheme or "").lower()
    netloc = (parsed.netloc or "").lower()
    path = parsed.path or ""
    if scheme not in ("http", "https") or not netloc or parsed.params:
        raise ValueError("Invalid redirect_uri for CSP form-action.")
    candidate = f"{scheme}://{netloc}{path}"
    return f"default-src 'none'; frame-ancestors 'none'; form-action 'self' {candidate}"


def _build_oauth_completion_response(redirect_uri: str, query_params: dict[str, str], *, approved: bool) -> HTMLResponse:
    """
    Build a secure, same-origin HTTP 200 HTML completion document for POST /oauth/authorize.
    Separates sensitive owner consent form submission from external callback navigation so
    Chromium's form-action CSP never blocks downstream OAuth client relay redirects.
    Zero scripts, zero third-party assets, strict CSP, no-referrer, no-store.
    """
    if not redirect_uri or any(
        ch in redirect_uri for ch in (" ", "\t", "\r", "\n", ";", ",", "'", '"', "*")
    ) or any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in redirect_uri):
        raise ValueError("Unsafe characters in redirect_uri for completion navigation.")
    parsed = urlparse(redirect_uri)
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.netloc or parsed.params or parsed.fragment:
        raise ValueError("Invalid redirect_uri for completion navigation.")

    sep = "&" if "?" in redirect_uri else "?"
    callback_url = f"{redirect_uri}{sep}{urlencode(query_params)}"
    escaped_url = html.escape(callback_url, quote=True)
    status_msg = "Authorization approved." if approved else "Authorization denied."
    body_html = (
        "<!doctype html><html><head>"
        '<meta charset="utf-8">'
        f'<meta http-equiv="refresh" content="0;url={escaped_url}">'
        "<title>OIS PLATFORM — Completing Authorization</title>"
        "</head><body>"
        f"<p>{status_msg} Redirecting to application&hellip;</p>"
        f'<p><a id="ois-continue-link" href="{escaped_url}">Continue</a></p>'
        "</body></html>"
    )
    return HTMLResponse(
        body_html,
        status_code=200,
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; form-action 'none'",
        },
    )


def validate_oauth_redirect_uri(
    redirect_uri: str,
    exact_allowlist: frozenset[str] = frozenset(),
    *,
    public_exposure: bool = False,
) -> bool:
    """
    Strict OAuth 2.1 redirect URI validation (RFC 6749 §3.1.2.3):
      - Rejects fragments, userinfo, `..`, and empty/oversized URIs.
      - When `public_exposure=True` (non-loopback issuer): REQUIRES exact match in `exact_allowlist`
        AND requires `https` scheme (unless exact allowlist explicitly registers a loopback test URI).
      - When `public_exposure=False` (local loopback testing): if `exact_allowlist` is provided,
        enforces exact match; otherwise permits ONLY loopback `http://127.0.0.1` or `http://localhost`.
    """
    if not redirect_uri or len(redirect_uri) > 512:
        return False
    parsed = urlparse(redirect_uri)
    if parsed.fragment or parsed.username or parsed.password or ".." in (parsed.path or ""):
        return False
    host = (parsed.hostname or "").lower()
    if not host or parsed.scheme not in ("http", "https"):
        return False

    if public_exposure:
        if not exact_allowlist:
            return False
        if redirect_uri not in exact_allowlist:
            return False
        # Public exposure requires HTTPS for all non-loopback redirect URIs
        if parsed.scheme != "https" and host not in ("127.0.0.1", "localhost"):
            return False
        return True

    if exact_allowlist:
        return redirect_uri in exact_allowlist
    return parsed.scheme == "http" and host in ("127.0.0.1", "localhost")


def scrub_sensitive_audit(text: str, workspace_root: Path | None = None) -> str:
    out = redact_secrets(scrub_internal_paths(text, workspace_root))
    for pat in EXTRA_SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out


@dataclass
class RemoteServerConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    mcp_path: str = "/mcp"
    profile: str = "remote_safe"
    allowed_hosts: set[str] = field(default_factory=set)
    allowed_origins: set[str] = field(default_factory=set)
    token_hash_registry: dict[str, TrustedHostAuthContext] = field(default_factory=dict)
    max_body_bytes: int = 131072         # 128 KiB for /mcp JSON-RPC
    max_response_bytes: int = 524288     # 512 KiB max MCP response payload
    max_concurrent_requests: int = 16    # Bounded in-flight MCP requests
    max_oauth_form_bytes: int = 8192     # 8 KiB for /oauth/token and /oauth/revoke forms
    max_oauth_authorize_form_bytes: int = 16384  # 16 KiB for POST /oauth/authorize (accommodates URL-encoded state up to 4096 chars)
    max_oauth_state_chars: int = 4096    # Bounded opaque OAuth state cap (accommodates Gemini >1024-char states)
    rate_limit_rpm: int = 60
    oauth_rate_limit_rpm: int = 30
    passcode_max_failures: int = 5
    passcode_lockout_seconds: int = 900
    max_sessions: int = 100
    max_oauth_csrf: int = 50
    max_oauth_codes: int = 50
    max_oauth_tokens: int = 100
    max_oauth_refresh_tokens: int = 100
    oauth_access_token_ttl_seconds: int = 3600
    oauth_refresh_token_ttl_seconds: int = 86400 * 7
    oauth_refresh_token_max_lifetime_seconds: int = 86400 * 30
    oauth_persistent_linking_non_rotating: bool = True
    session_ttl_seconds: int = 1800
    max_audit_memory_events: int = 500
    max_audit_file_bytes: int = 5 * 1024 * 1024  # 5 MiB bounded audit file
    oauth_issuer_url: str | None = None
    oauth_client_id: str | None = None
    oauth_client_secret_sha256: str | None = None
    oauth_owner_passcode_sha256: str | None = None
    oauth_exact_redirect_uris: frozenset[str] = frozenset()
    audit_log_path: Path | None = None

    def __post_init__(self) -> None:
        if not self.mcp_path.startswith("/"):
            self.mcp_path = "/" + self.mcp_path
        default_hosts = {
            f"127.0.0.1:{self.port}",
            f"localhost:{self.port}",
            "127.0.0.1",
            "localhost",
        }
        if self.oauth_issuer_url:
            p = urlparse(self.oauth_issuer_url)
            if p.netloc:
                default_hosts.add(p.netloc.lower())
        self.allowed_hosts = {h.lower().strip() for h in (self.allowed_hosts | default_hosts) if h.strip()}

        default_origins = {
            f"http://127.0.0.1:{self.port}",
            f"http://localhost:{self.port}",
        }
        if self.oauth_issuer_url:
            iss_orig = _extract_origin(self.oauth_issuer_url)
            if iss_orig:
                default_origins.add(iss_orig)
        self.allowed_origins = {o.lower().rstrip("/") for o in (self.allowed_origins | default_origins) if o.strip()}


def hash_bearer_token(plaintext_token: str) -> str:
    return hashlib.sha256(plaintext_token.encode("utf-8")).hexdigest()


def load_token_registry(
    tokens_file: Path | None = None,
    env_token_var: str = "OIS_MCP_AUTH_TOKEN",
    profile: str = "remote_safe",
) -> dict[str, TrustedHostAuthContext]:
    registry: dict[str, TrustedHostAuthContext] = {}
    safe_perms = SAFE_OAUTH_SCOPES
    full_perms = FULL_OAUTH_SCOPES

    if tokens_file is not None and tokens_file.exists():
        raw = json.loads(tokens_file.read_text(encoding="utf-8"))
        for entry in raw.get("tokens", []):
            thash = str(entry["token_sha256"]).lower().strip()
            if len(thash) != 64:
                raise ValueError("Invalid token_sha256 length in auth tokens file; must be 64-char hex SHA-256.")
            perms = frozenset(entry.get("permissions", []))
            if profile == "remote_safe":
                perms = perms & safe_perms
            registry[thash] = TrustedHostAuthContext(
                caller_id=entry["caller_id"],
                permissions=perms,
                auth_source="bearer_token_sha256_file",
            )

    env_val = os.environ.get(env_token_var, "").strip()
    if env_val:
        thash = hash_bearer_token(env_val)
        perms = safe_perms if profile == "remote_safe" else full_perms
        registry[thash] = TrustedHostAuthContext(
            caller_id=os.environ.get("OIS_MCP_CALLER_ID", "remote_bearer_client"),
            permissions=perms,
            auth_source=f"env:{env_token_var}",
        )

    return registry


class SlidingWindowRateLimiter:
    def __init__(self, max_requests_per_window: int, window_seconds: float = 60.0, max_keys: int = 1024):
        self.limit = max(1, max_requests_per_window)
        self.window_seconds = window_seconds
        self.max_keys = max(16, max_keys)
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        if len(self._hits) >= self.max_keys and key not in self._hits:
            stale = [k for k, dq in self._hits.items() if not dq or dq[-1] < cutoff]
            for k in stale:
                del self._hits[k]
            if len(self._hits) >= self.max_keys:
                oldest_key = min(self._hits, key=lambda k: self._hits[k][-1] if self._hits[k] else 0.0)
                del self._hits[oldest_key]
        q = self._hits.setdefault(key, deque())
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.limit:
            retry_after = max(1, int(self.window_seconds - (now - q[0])))
            return False, retry_after
        q.append(now)
        return True, 0


class OISStreamableHTTPMCPApp:
    """Public-exposure hardened ASGI MCP Streamable HTTP + Bearer & OAuth 2.1 PKCE server."""

    def __init__(self, adapter: LocalMCPAdapter, config: RemoteServerConfig):
        self.adapter = adapter
        self.config = config
        self.rate_limiter = SlidingWindowRateLimiter(config.rate_limit_rpm, window_seconds=60.0)
        self.oauth_rate_limiter = SlidingWindowRateLimiter(config.oauth_rate_limit_rpm, window_seconds=60.0)
        self._passcode_failures: deque[float] = deque()
        self.sessions: dict[str, dict[str, Any]] = {}
        self.http_audit_events: deque[dict[str, Any]] = deque(maxlen=config.max_audit_memory_events)
        self._oauth_csrf: dict[str, dict[str, Any]] = {}
        self._oauth_codes: dict[str, dict[str, Any]] = {}
        self._oauth_tokens: dict[str, dict[str, Any]] = {}
        self._oauth_refresh_tokens: dict[str, dict[str, Any]] = {}
        self._inflight_sem = asyncio.Semaphore(max(1, config.max_concurrent_requests))

    def _oauth_ready(self) -> bool:
        if not (
            self.config.oauth_issuer_url
            and self.config.oauth_client_id
            and self.config.oauth_client_secret_sha256
            and self.config.oauth_owner_passcode_sha256
        ):
            return False
        if not is_loopback_url(self.config.oauth_issuer_url) and not self.config.oauth_exact_redirect_uris:
            return False
        return True

    def _canonical_resource_url(self) -> str:
        base = (self.config.oauth_issuer_url or f"http://{self.config.host}:{self.config.port}").rstrip("/")
        return f"{base}{self.config.mcp_path}"

    def _client_key(self, request: Request) -> str:
        client = request.client
        return client.host if client else "unknown"

    def _req_id(self, request: Request) -> str:
        rid = getattr(request.state, "request_id", None)
        if not rid:
            rid = secrets.token_hex(6)
            request.state.request_id = rid
        return rid

    def _audit(self, event: dict[str, Any]) -> None:
        entry = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **event}
        safe_line = scrub_sensitive_audit(json.dumps(entry, sort_keys=True), self.adapter.workspace_dir)
        self.http_audit_events.append(json.loads(safe_line))
        if self.config.audit_log_path is not None:
            self.config.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            if self.config.audit_log_path.exists() and self.config.audit_log_path.stat().st_size >= self.config.max_audit_file_bytes:
                rotated = self.config.audit_log_path.with_suffix(self.config.audit_log_path.suffix + ".1")
                try:
                    if rotated.exists():
                        rotated.unlink()
                    self.config.audit_log_path.replace(rotated)
                except OSError:
                    self.config.audit_log_path.write_text("", encoding="utf-8")
            with self.config.audit_log_path.open("a", encoding="utf-8") as f:
                f.write(safe_line + "\n")

    def _prune_ephemeral_state(self) -> None:
        now_m = time.monotonic()
        for sid in [k for k, s in self.sessions.items() if (now_m - s["last_seen"]) > self.config.session_ttl_seconds]:
            del self.sessions[sid]
        now_t = time.time()
        for tok in [k for k, v in self._oauth_csrf.items() if v["exp"] < now_t]:
            del self._oauth_csrf[tok]
        for code in [k for k, v in self._oauth_codes.items() if v["exp"] < now_t]:
            del self._oauth_codes[code]
        for thash in [k for k, v in self._oauth_tokens.items() if v["exp"] < now_t]:
            del self._oauth_tokens[thash]
        for rhash in [k for k, v in self._oauth_refresh_tokens.items() if v["exp"] < now_t or v["max_exp"] < now_t]:
            del self._oauth_refresh_tokens[rhash]
        cutoff_p = now_m - self.config.passcode_lockout_seconds
        while self._passcode_failures and self._passcode_failures[0] < cutoff_p:
            self._passcode_failures.popleft()

    def _validate_host_and_origin(self, request: Request, *, check_origin: bool = True) -> JSONResponse | None:
        host = (request.headers.get("host") or "").lower().strip()
        if not host or host not in self.config.allowed_hosts:
            self._audit({"event": "HOST_REJECTED", "host": host, "path": request.url.path})
            return JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Forbidden: untrusted Host header (DNS rebinding protection)."}},
                status_code=403,
            )

        if check_origin:
            origin = request.headers.get("origin")
            if origin is not None:
                norm_origin = origin.lower().rstrip("/")
                if norm_origin not in self.config.allowed_origins:
                    self._audit({"event": "ORIGIN_REJECTED", "origin": norm_origin, "path": request.url.path})
                    return JSONResponse(
                        {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Forbidden: untrusted Origin header."}},
                        status_code=403,
                    )
        return None

    async def _read_bounded_body(self, request: Request, max_bytes: int) -> bytes:
        """Enforce body byte limit BEFORE excessive buffering (both Content-Length and chunked streams)."""
        cl_hdr = request.headers.get("content-length")
        if cl_hdr is not None:
            try:
                cl_val = int(cl_hdr)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if cl_val < 0:
                raise ValueError("Negative Content-Length header.")
            if cl_val > max_bytes:
                raise BodyTooLargeError(f"Content-Length {cl_val} exceeds {max_bytes} bytes.")
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise BodyTooLargeError(f"Streamed body exceeds {max_bytes} bytes.")
            chunks.append(chunk)
        return b"".join(chunks)

    async def _read_bounded_form(self, request: Request, max_bytes: int | None = None) -> dict[str, str]:
        raw = await self._read_bounded_body(request, max_bytes if max_bytes is not None else self.config.max_oauth_form_bytes)
        parsed = parse_qs(raw.decode("utf-8", errors="strict"), keep_blank_values=True, max_num_fields=32)
        return {k: (v[0] if v else "") for k, v in parsed.items()}

    def _extract_oauth_client_creds(self, request: Request, form: dict[str, str]) -> tuple[str, str]:
        client_id = form.get("client_id", "")
        client_secret = form.get("client_secret", "")
        scheme_lower, cred_param, _ = _parse_auth_header(request.headers.get("authorization") or "")
        if scheme_lower == "basic" and cred_param and not client_secret:
            try:
                decoded = base64.b64decode(cred_param, validate=True).decode("utf-8")
                cid_b, csec_b = decoded.split(":", 1)
                client_id = client_id or cid_b
                client_secret = csec_b
            except Exception:
                return "", ""
        return client_id, client_secret

    def _verify_oauth_client(self, client_id: str, client_secret: str) -> bool:
        if not self._oauth_ready():
            return False
        assert self.config.oauth_client_id and self.config.oauth_client_secret_sha256
        return (
            hmac.compare_digest(client_id, self.config.oauth_client_id)
            and bool(client_secret)
            and hmac.compare_digest(hash_bearer_token(client_secret), self.config.oauth_client_secret_sha256)
        )

    def _validate_oauth_scopes(self, raw_scope: str) -> tuple[frozenset[str] | None, str | None]:
        allowed = SAFE_OAUTH_SCOPES if self.config.profile == "remote_safe" else FULL_OAUTH_SCOPES
        if not raw_scope.strip():
            return allowed, None
        requested = {s.strip() for s in raw_scope.split() if s.strip()}
        disallowed = requested - allowed
        if disallowed:
            return None, f"Disallowed or unknown scope(s): {sorted(disallowed)}"
        return frozenset(requested), None

    def _authenticate(self, request: Request) -> tuple[TrustedHostAuthContext | None, str | None, JSONResponse | None]:
        """Returns (auth_context, credential_fingerprint_sha256, error_response). RFC 9110 §11.1 compliant."""
        rid = self._req_id(request)
        auth_header = request.headers.get("authorization") or ""
        scheme_lower, presented, scheme_cat = _parse_auth_header(auth_header)

        meta_part = ""
        if self._oauth_ready() and self.config.oauth_issuer_url:
            meta_part = f', resource_metadata="{self.config.oauth_issuer_url.rstrip("/")}/.well-known/oauth-protected-resource"'
        www_hdr = f'Bearer realm="ois-mcp-server"{meta_part}'
        www_invalid_hdr = f'Bearer realm="ois-mcp-server", error="invalid_token"{meta_part}'

        if not scheme_lower:
            self._audit({
                "event": "AUTH_MISSING_HEADER",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "auth_scheme_category": "none",
                "status_code": 401,
            })
            return None, None, JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized: missing Authorization header."}},
                status_code=401,
                headers={"WWW-Authenticate": www_hdr},
            )

        if scheme_lower != "bearer":
            self._audit({
                "event": "AUTH_UNSUPPORTED_SCHEME",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "auth_scheme_category": scheme_cat,
                "status_code": 401,
            })
            return None, None, JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized: Bearer authentication scheme required."}},
                status_code=401,
                headers={"WWW-Authenticate": www_hdr},
            )

        if not presented:
            self._audit({
                "event": "AUTH_EMPTY_BEARER",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "auth_scheme_category": "bearer",
                "status_code": 401,
            })
            return None, None, JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized: empty Bearer token."}},
                status_code=401,
                headers={"WWW-Authenticate": www_invalid_hdr},
            )

        presented_hash = hash_bearer_token(presented)
        for registered_hash, ctx in self.config.token_hash_registry.items():
            if hmac.compare_digest(presented_hash, registered_hash):
                self._audit({
                    "event": "AUTH_SUCCEEDED",
                    "request_id": rid,
                    "method": request.method,
                    "path": request.url.path,
                    "auth_scheme_category": "bearer",
                    "caller_id": ctx.caller_id,
                    "auth_source": ctx.auth_source,
                })
                return ctx, presented_hash, None

        oauth_rec = self._oauth_tokens.get(presented_hash)
        if oauth_rec is not None:
            if oauth_rec["exp"] >= time.time():
                if oauth_rec.get("resource") and oauth_rec["resource"] != self._canonical_resource_url():
                    self._audit({
                        "event": "AUTH_RESOURCE_MISMATCH",
                        "request_id": rid,
                        "method": request.method,
                        "path": request.url.path,
                        "auth_scheme_category": "bearer",
                        "status_code": 401,
                    })
                    return None, None, JSONResponse(
                        {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized: token resource binding mismatch."}},
                        status_code=401,
                        headers={"WWW-Authenticate": www_invalid_hdr},
                    )
                ctx = oauth_rec["auth_context"]
                self._audit({
                    "event": "AUTH_SUCCEEDED",
                    "request_id": rid,
                    "method": request.method,
                    "path": request.url.path,
                    "auth_scheme_category": "bearer",
                    "caller_id": ctx.caller_id,
                    "auth_source": ctx.auth_source,
                })
                return ctx, presented_hash, None
            del self._oauth_tokens[presented_hash]
            self._audit({
                "event": "AUTH_EXPIRED_TOKEN",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "auth_scheme_category": "bearer",
                "status_code": 401,
            })
            return None, None, JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized: expired Bearer token."}},
                status_code=401,
                headers={"WWW-Authenticate": f'Bearer realm="ois-mcp-server", error="invalid_token", error_description="The access token expired"{meta_part}'},
            )

        self._audit({
            "event": "AUTH_INVALID_TOKEN",
            "request_id": rid,
            "method": request.method,
            "path": request.url.path,
            "auth_scheme_category": "bearer",
            "status_code": 401,
        })
        return None, None, JSONResponse(
            {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized: invalid or revoked Bearer token."}},
            status_code=401,
            headers={"WWW-Authenticate": www_invalid_hdr},
        )

    def _format_mcp_response(self, request: Request, payload: dict[str, Any], headers: dict[str, str], status_code: int = 200) -> Response:
        rid = self._req_id(request)
        sec_headers = {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            **headers,
        }
        try:
            serialized = json.dumps(payload, sort_keys=True)
            serialized_bytes = len(serialized.encode("utf-8"))
        except Exception as exc:
            self._audit({
                "event": "RESPONSE_SERIALIZATION_FAILED",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "status_code": 500,
                "error_type": type(exc).__name__,
            })
            err_payload = {
                "jsonrpc": "2.0",
                "id": payload.get("id") if isinstance(payload, dict) else None,
                "error": {"code": -32603, "message": "Internal error: response serialization failed."},
            }
            return JSONResponse(err_payload, status_code=500, headers=sec_headers)

        if serialized_bytes > self.config.max_response_bytes:
            self._audit({
                "event": "RESPONSE_TOO_LARGE",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "bytes": serialized_bytes,
                "max_response_bytes": self.config.max_response_bytes,
                "status_code": 500,
            })
            err_payload = {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {"code": -32002, "message": f"Response payload exceeds max_response_bytes ({self.config.max_response_bytes})."},
            }
            return JSONResponse(err_payload, status_code=500, headers=sec_headers)

        accept = (request.headers.get("accept") or "").lower()
        if "text/event-stream" in accept and "application/json" not in accept:
            body = f"event: message\ndata: {serialized}\n\n"
            self._audit({
                "event": "RESPONSE_FORMATTED",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "status_code": status_code,
                "payload_bytes": len(body.encode("utf-8")),
                "media_type": "text/event-stream",
            })
            return PlainTextResponse(body, status_code=status_code, media_type="text/event-stream", headers=sec_headers)

        self._audit({
            "event": "RESPONSE_FORMATTED",
            "request_id": rid,
            "method": request.method,
            "path": request.url.path,
            "status_code": status_code,
            "payload_bytes": serialized_bytes,
            "media_type": "application/json",
        })
        return JSONResponse(payload, status_code=status_code, headers=sec_headers)

    async def handle_healthz(self, request: Request) -> Response:
        host_err = self._validate_host_and_origin(request, check_origin=False)
        if host_err is not None:
            return host_err
        return JSONResponse({
            "status": "ok",
            "server": SERVER_NAME,
            "version": f"{SERVER_VERSION}-patch11",
            "transport": "streamable-http",
            "profile": self.config.profile,
            "oauth_enabled": self._oauth_ready(),
        })

    # --- Hardened OAuth 2.1 Discovery & PKCE Endpoints ---

    async def handle_oauth_protected_resource(self, request: Request) -> Response:
        host_err = self._validate_host_and_origin(request, check_origin=False)
        if host_err is not None:
            return host_err
        allowed, retry = self.oauth_rate_limiter.allow(f"meta:{self._client_key(request)}")
        if not allowed:
            return JSONResponse({"error": "rate_limit_exceeded"}, status_code=429, headers={"Retry-After": str(retry)})
        if not self._oauth_ready() or not self.config.oauth_issuer_url:
            return JSONResponse({"error": "OAuth 2.1 is not enabled on this server instance."}, status_code=404)
        base = self.config.oauth_issuer_url.rstrip("/")
        return JSONResponse({
            "resource": f"{base}{self.config.mcp_path}",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": sorted(SAFE_OAUTH_SCOPES),
        })

    async def handle_oauth_auth_server_meta(self, request: Request) -> Response:
        host_err = self._validate_host_and_origin(request, check_origin=False)
        if host_err is not None:
            return host_err
        allowed, retry = self.oauth_rate_limiter.allow(f"meta:{self._client_key(request)}")
        if not allowed:
            return JSONResponse({"error": "rate_limit_exceeded"}, status_code=429, headers={"Retry-After": str(retry)})
        if not self._oauth_ready() or not self.config.oauth_issuer_url:
            return JSONResponse({"error": "OAuth 2.1 is not enabled on this server instance."}, status_code=404)
        base = self.config.oauth_issuer_url.rstrip("/")
        return JSONResponse({
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "revocation_endpoint": f"{base}/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "authorization_response_iss_parameter_supported": True,
            "scopes_supported": sorted(SAFE_OAUTH_SCOPES),
        })

    async def handle_oauth_authorize(self, request: Request) -> Response:
        # Host always validated; Origin validated on POST consent form (must be same-origin if present)
        ho_err = self._validate_host_and_origin(request, check_origin=(request.method == "POST"))
        if ho_err is not None:
            return ho_err
        allowed, retry = self.oauth_rate_limiter.allow(f"auth:{self._client_key(request)}")
        if not allowed:
            return JSONResponse({"error": "rate_limit_exceeded"}, status_code=429, headers={"Retry-After": str(retry)})
        if not self._oauth_ready():
            return JSONResponse({"error": "OAuth 2.1 not configured."}, status_code=404)
        self._prune_ephemeral_state()

        public_exp = not is_loopback_url(self.config.oauth_issuer_url)
        canonical_res = self._canonical_resource_url()

        if request.method == "GET":
            if len(self._oauth_csrf) >= self.config.max_oauth_csrf:
                return JSONResponse({"error": "temporarily_unavailable", "error_description": "Active consent queue full."}, status_code=503)
            q = request.query_params
            response_type = q.get("response_type", "")
            client_id = q.get("client_id", "")
            redirect_uri = q.get("redirect_uri", "")
            code_challenge = q.get("code_challenge", "")
            code_challenge_method = q.get("code_challenge_method", "")
            state = q.get("state", "")
            raw_scope = q.get("scope", "")
            resource = q.get("resource", "")

            if response_type != "code":
                return JSONResponse({"error": "unsupported_response_type"}, status_code=400)
            if len(state) > self.config.max_oauth_state_chars:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": f"OAuth state exceeds {self.config.max_oauth_state_chars} characters."},
                    status_code=400,
                )
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in state):
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "OAuth state contains forbidden control characters."},
                    status_code=400,
                )
            if not hmac.compare_digest(client_id, self.config.oauth_client_id or ""):
                return JSONResponse({"error": "invalid_client"}, status_code=400)
            if not validate_oauth_redirect_uri(redirect_uri, self.config.oauth_exact_redirect_uris, public_exposure=public_exp):
                self._audit({"event": "OAUTH_REDIRECT_URI_REJECTED", "redirect_uri": redirect_uri})
                return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
            if code_challenge_method != "S256" or not PKCE_CHALLENGE_RE.match(code_challenge):
                return JSONResponse({"error": "invalid_request", "error_description": "Valid PKCE S256 code_challenge required."}, status_code=400)

            granted_scopes, scope_err = self._validate_oauth_scopes(raw_scope)
            if scope_err is not None or granted_scopes is None:
                return JSONResponse({"error": "invalid_scope", "error_description": scope_err}, status_code=400)

            if resource and resource.rstrip("/") != canonical_res.rstrip("/"):
                return JSONResponse({"error": "invalid_target", "error_description": "Resource parameter does not match MCP endpoint."}, status_code=400)

            csrf_token = secrets.token_urlsafe(24)
            scope_str = " ".join(sorted(granted_scopes))
            self._oauth_csrf[csrf_token] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "state": state,
                "scopes": granted_scopes,
                "resource": canonical_res,
                "exp": time.time() + 300,
            }
            form_html = (
                "<!doctype html><html><body><h2>OIS PLATFORM Local MCP — Owner Authorization Required</h2>"
                f"<p>Client <b>{html.escape(client_id)}</b> requests scopes <b>{html.escape(scope_str)}</b> "
                f"for resource <code>{html.escape(canonical_res)}</code> (profile={html.escape(self.config.profile)}).</p>"
                '<form method="POST">'
                f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">'
                f'<input type="hidden" name="client_id" value="{html.escape(client_id)}">'
                f'<input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}">'
                f'<input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}">'
                f'<input type="hidden" name="state" value="{html.escape(state)}">'
                '<label>Owner Consent Passcode: <input type="password" name="owner_passcode" required autocomplete="off"></label><br><br>'
                '<button type="submit" name="decision" value="approve">Approve</button> '
                '<button type="submit" name="decision" value="deny" formnovalidate>Deny</button>'
                "</form></body></html>"
            )
            return HTMLResponse(
                form_html,
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "strict-origin",
                    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; form-action 'self'",
                },
            )

        # POST consent approval
        if len(self._passcode_failures) >= self.config.passcode_max_failures:
            retry_after = max(1, int(self.config.passcode_lockout_seconds - (time.monotonic() - self._passcode_failures[0])))
            self._audit({"event": "OAUTH_PASSCODE_LOCKOUT_ACTIVE"})
            return JSONResponse(
                {"error": "access_denied", "error_description": "Too many failed owner passcode attempts; temporarily locked."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        try:
            form = await self._read_bounded_form(request, max_bytes=self.config.max_oauth_authorize_form_bytes)
        except BodyTooLargeError as exc:
            return JSONResponse({"error": "invalid_request", "error_description": str(exc)}, status_code=413)
        except Exception:
            return JSONResponse({"error": "invalid_request", "error_description": "Malformed form body."}, status_code=400)

        csrf_token = form.get("csrf_token", "")
        owner_passcode = form.get("owner_passcode", "")
        client_id = form.get("client_id", "")
        redirect_uri = form.get("redirect_uri", "")
        code_challenge = form.get("code_challenge", "")
        state = form.get("state", "")
        decision = form.get("decision", "deny")

        csrf_rec = self._oauth_csrf.pop(csrf_token, None)
        if csrf_rec is None or csrf_rec["exp"] < time.time():
            self._audit({"event": "OAUTH_CSRF_REJECTED", "client_id": client_id})
            return JSONResponse({"error": "access_denied", "error_description": "Missing, expired, or replayed CSRF token."}, status_code=403)

        if (
            csrf_rec["client_id"] != client_id
            or csrf_rec["redirect_uri"] != redirect_uri
            or csrf_rec["code_challenge"] != code_challenge
            or csrf_rec["state"] != state
        ):
            self._audit({"event": "OAUTH_CSRF_PARAM_TAMPER_REJECTED", "client_id": client_id})
            return JSONResponse({"error": "invalid_request", "error_description": "Consent parameters do not match issued CSRF token."}, status_code=403)

        iss_val = (self.config.oauth_issuer_url or "").rstrip("/")
        if decision != "approve":
            self._audit({"event": "OAUTH_CONSENT_DENIED", "client_id": client_id})
            return _build_oauth_completion_response(
                redirect_uri,
                {"error": "access_denied", "state": state, "iss": iss_val},
                approved=False,
            )

        assert self.config.oauth_owner_passcode_sha256 is not None
        if not owner_passcode or not hmac.compare_digest(hash_bearer_token(owner_passcode), self.config.oauth_owner_passcode_sha256):
            self._passcode_failures.append(time.monotonic())
            self._audit({"event": "OAUTH_OWNER_PASSCODE_REJECTED", "client_id": client_id, "failures": len(self._passcode_failures)})
            return JSONResponse({"error": "access_denied", "error_description": "Invalid owner consent passcode."}, status_code=403)

        if len(self._oauth_codes) >= self.config.max_oauth_codes:
            return JSONResponse({"error": "temporarily_unavailable", "error_description": "Authorization code cap reached."}, status_code=503)

        code = secrets.token_urlsafe(24)
        self._oauth_codes[code] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "scopes": csrf_rec["scopes"],
            "resource": csrf_rec["resource"],
            "exp": time.time() + 180,
        }
        self._audit({"event": "OAUTH_CODE_ISSUED", "client_id": client_id})
        return _build_oauth_completion_response(
            redirect_uri,
            {"code": code, "state": state, "iss": iss_val},
            approved=True,
        )

    async def handle_oauth_token(self, request: Request) -> Response:
        ho_err = self._validate_host_and_origin(request, check_origin=True)
        if ho_err is not None:
            return ho_err
        allowed, retry = self.oauth_rate_limiter.allow(f"token:{self._client_key(request)}")
        if not allowed:
            return JSONResponse({"error": "rate_limit_exceeded"}, status_code=429, headers={"Retry-After": str(retry)})
        if not self._oauth_ready():
            return JSONResponse({"error": "OAuth 2.1 not configured."}, status_code=404)
        self._prune_ephemeral_state()

        try:
            form = await self._read_bounded_form(request)
        except BodyTooLargeError as exc:
            return JSONResponse({"error": "invalid_request", "error_description": str(exc)}, status_code=413)
        except Exception:
            return JSONResponse({"error": "invalid_request", "error_description": "Malformed form body."}, status_code=400)

        rid = self._req_id(request)
        grant_type = form.get("grant_type", "")
        resource = form.get("resource", "")
        client_id, client_secret = self._extract_oauth_client_creds(request, form)

        if grant_type not in ("authorization_code", "refresh_token"):
            return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
        if not self._verify_oauth_client(client_id, client_secret):
            self._audit({"event": "OAUTH_CLIENT_AUTH_FAILED", "request_id": rid, "client_id": client_id, "grant_type": grant_type})
            return JSONResponse({"error": "invalid_client"}, status_code=401)

        now_t = time.time()
        access_ttl = max(60, int(self.config.oauth_access_token_ttl_seconds))
        refresh_ttl = max(300, int(self.config.oauth_refresh_token_ttl_seconds))
        refresh_max_life = max(refresh_ttl, int(self.config.oauth_refresh_token_max_lifetime_seconds))

        if grant_type == "authorization_code":
            code = form.get("code", "")
            redirect_uri = form.get("redirect_uri", "")
            code_verifier = form.get("code_verifier", "")
            if not PKCE_VERIFIER_RE.match(code_verifier):
                return JSONResponse({"error": "invalid_grant", "error_description": "Malformed PKCE code_verifier."}, status_code=400)

            rec = self._oauth_codes.pop(code, None)
            if rec is None or rec["exp"] < now_t or rec["client_id"] != client_id or rec["redirect_uri"] != redirect_uri:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

            if resource and resource.rstrip("/") != rec["resource"].rstrip("/"):
                return JSONResponse({"error": "invalid_target", "error_description": "Resource parameter mismatch."}, status_code=400)

            digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
            computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            if not hmac.compare_digest(computed, rec["code_challenge"]):
                self._audit({"event": "OAUTH_PKCE_MISMATCH", "request_id": rid, "client_id": client_id})
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed."}, status_code=400)

            if len(self._oauth_tokens) >= self.config.max_oauth_tokens or len(self._oauth_refresh_tokens) >= self.config.max_oauth_refresh_tokens:
                return JSONResponse({"error": "temporarily_unavailable", "error_description": "Active token cap reached."}, status_code=503)

            access_token = secrets.token_urlsafe(32)
            refresh_token = secrets.token_urlsafe(32)
            grant_id = secrets.token_hex(12)
            granted_scopes: frozenset[str] = rec["scopes"]
            if self.config.profile == "remote_safe":
                granted_scopes = granted_scopes & SAFE_OAUTH_SCOPES

            ahash = hash_bearer_token(access_token)
            rhash = hash_bearer_token(refresh_token)
            self._oauth_tokens[ahash] = {
                "client_id": client_id,
                "grant_id": grant_id,
                "resource": rec["resource"],
                "auth_context": TrustedHostAuthContext(
                    caller_id=f"oauth_{client_id}"[:60],
                    permissions=granted_scopes,
                    auth_source="oauth2_1_pkce_owner_approved",
                ),
                "exp": now_t + access_ttl,
            }
            self._oauth_refresh_tokens[rhash] = {
                "client_id": client_id,
                "grant_id": grant_id,
                "resource": rec["resource"],
                "scopes": granted_scopes,
                "created_at": now_t,
                "exp": now_t + refresh_ttl,
                "max_exp": now_t + refresh_max_life,
                "active_access_token_hash": ahash,
            }
            self._audit({
                "event": "OAUTH_TOKEN_ISSUED",
                "request_id": rid,
                "client_id": client_id,
                "grant_type": "authorization_code",
                "scopes": sorted(granted_scopes),
                "refresh_token_issued": True,
            })
            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "bearer",
                    "expires_in": access_ttl,
                    "refresh_token": refresh_token,
                    "scope": " ".join(sorted(granted_scopes)),
                },
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        # grant_type == "refresh_token"
        presented_rt = form.get("refresh_token", "").strip()
        if not presented_rt:
            return JSONResponse({"error": "invalid_request", "error_description": "Missing refresh_token."}, status_code=400)
        rhash = hash_bearer_token(presented_rt)
        rrec = self._oauth_refresh_tokens.get(rhash)
        if rrec is None or rrec["client_id"] != client_id:
            self._audit({"event": "OAUTH_REFRESH_REJECTED", "request_id": rid, "client_id": client_id, "reason": "invalid_or_unknown"})
            return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or revoked refresh token."}, status_code=400)
        if now_t > rrec["exp"] or now_t > rrec["max_exp"]:
            del self._oauth_refresh_tokens[rhash]
            self._audit({"event": "OAUTH_REFRESH_REJECTED", "request_id": rid, "client_id": client_id, "reason": "expired"})
            return JSONResponse({"error": "invalid_grant", "error_description": "Refresh token expired."}, status_code=400)

        if resource and resource.rstrip("/") != rrec["resource"].rstrip("/"):
            return JSONResponse({"error": "invalid_target", "error_description": "Resource parameter mismatch."}, status_code=400)

        raw_scope = form.get("scope", "").strip()
        granted_scopes = rrec["scopes"]
        if raw_scope:
            req_scopes = frozenset(s.strip() for s in raw_scope.split() if s.strip())
            if not req_scopes.issubset(rrec["scopes"]):
                return JSONResponse({"error": "invalid_scope", "error_description": "Requested scope exceeds original grant."}, status_code=400)
            granted_scopes = req_scopes
        if self.config.profile == "remote_safe":
            granted_scopes = granted_scopes & SAFE_OAUTH_SCOPES

        # Remove superseded access token for this grant before checking token cap
        old_ahash = rrec.get("active_access_token_hash")
        if old_ahash and old_ahash in self._oauth_tokens:
            del self._oauth_tokens[old_ahash]

        if len(self._oauth_tokens) >= self.config.max_oauth_tokens:
            return JSONResponse({"error": "temporarily_unavailable", "error_description": "Active token cap reached."}, status_code=503)

        new_access_token = secrets.token_urlsafe(32)
        new_ahash = hash_bearer_token(new_access_token)
        grant_id = rrec["grant_id"]
        self._oauth_tokens[new_ahash] = {
            "client_id": client_id,
            "grant_id": grant_id,
            "resource": rrec["resource"],
            "auth_context": TrustedHostAuthContext(
                caller_id=f"oauth_{client_id}"[:60],
                permissions=granted_scopes,
                auth_source="oauth2_1_refresh_token",
            ),
            "exp": now_t + access_ttl,
        }

        # Rebind active MCP sessions belonging exclusively to this same client + grant_id
        rebound_sessions = 0
        for sess in self.sessions.values():
            if sess.get("grant_id") == grant_id and sess.get("caller_id") == f"oauth_{client_id}"[:60]:
                sess["credential_fingerprint"] = new_ahash
                rebound_sessions += 1

        if self.config.oauth_persistent_linking_non_rotating:
            rrec["exp"] = min(now_t + refresh_ttl, rrec["max_exp"])
            rrec["active_access_token_hash"] = new_ahash
            returned_rt = presented_rt
        else:
            del self._oauth_refresh_tokens[rhash]
            returned_rt = secrets.token_urlsafe(32)
            new_rhash = hash_bearer_token(returned_rt)
            self._oauth_refresh_tokens[new_rhash] = {
                "client_id": client_id,
                "grant_id": grant_id,
                "resource": rrec["resource"],
                "scopes": rrec["scopes"],
                "created_at": rrec["created_at"],
                "exp": min(now_t + refresh_ttl, rrec["max_exp"]),
                "max_exp": rrec["max_exp"],
                "active_access_token_hash": new_ahash,
            }

        self._audit({
            "event": "OAUTH_TOKEN_REFRESHED",
            "request_id": rid,
            "client_id": client_id,
            "scopes": sorted(granted_scopes),
            "non_rotating": self.config.oauth_persistent_linking_non_rotating,
            "rebound_sessions": rebound_sessions,
        })
        return JSONResponse(
            {
                "access_token": new_access_token,
                "token_type": "bearer",
                "expires_in": access_ttl,
                "refresh_token": returned_rt,
                "scope": " ".join(sorted(granted_scopes)),
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    async def handle_oauth_revoke(self, request: Request) -> Response:
        ho_err = self._validate_host_and_origin(request, check_origin=True)
        if ho_err is not None:
            return ho_err
        allowed, retry = self.oauth_rate_limiter.allow(f"revoke:{self._client_key(request)}")
        if not allowed:
            return JSONResponse({"error": "rate_limit_exceeded"}, status_code=429, headers={"Retry-After": str(retry)})
        if not self._oauth_ready():
            return JSONResponse({"error": "OAuth 2.1 not configured."}, status_code=404)

        try:
            form = await self._read_bounded_form(request)
        except BodyTooLargeError as exc:
            return JSONResponse({"error": "invalid_request", "error_description": str(exc)}, status_code=413)
        except Exception:
            return JSONResponse({"error": "invalid_request", "error_description": "Malformed form body."}, status_code=400)

        client_id, client_secret = self._extract_oauth_client_creds(request, form)
        if not self._verify_oauth_client(client_id, client_secret):
            self._audit({"event": "OAUTH_REVOKE_UNAUTH_CLIENT", "client_id": client_id})
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        rid = self._req_id(request)
        token = form.get("token", "").strip()
        if token:
            thash = hash_bearer_token(token)
            revoked_grant_id = None
            tok_rec = self._oauth_tokens.get(thash)
            if tok_rec is not None and tok_rec.get("client_id") == client_id:
                del self._oauth_tokens[thash]
                for sid in [k for k, s in self.sessions.items() if s.get("credential_fingerprint") == thash]:
                    del self.sessions[sid]
                self._audit({"event": "OAUTH_TOKEN_REVOKED", "request_id": rid, "client_id": client_id, "token_kind": "access_token"})

            rt_rec = self._oauth_refresh_tokens.get(thash)
            if rt_rec is not None and rt_rec.get("client_id") == client_id:
                revoked_grant_id = rt_rec.get("grant_id")
                del self._oauth_refresh_tokens[thash]
                # RFC 7009 §2.1: revoking a refresh token invalidates all access tokens & sessions for that grant
                for ah in [k for k, v in self._oauth_tokens.items() if v.get("grant_id") == revoked_grant_id]:
                    del self._oauth_tokens[ah]
                for sid in [k for k, s in self.sessions.items() if s.get("grant_id") == revoked_grant_id]:
                    del self.sessions[sid]
                self._audit({"event": "OAUTH_TOKEN_REVOKED", "request_id": rid, "client_id": client_id, "token_kind": "refresh_token"})
        return Response(status_code=200)

    # --- MCP Streamable HTTP Endpoint ---

    async def handle_mcp(self, request: Request) -> Response:
        if self._inflight_sem.locked():
            self._audit({"event": "CONCURRENCY_LIMIT_REJECTED", "path": request.url.path})
            return JSONResponse({"jsonrpc": "2.0", "error": {"code": -32002, "message": "Server busy: concurrent request limit reached."}}, status_code=503)
        async with self._inflight_sem:
            return await self._handle_mcp_inner(request)

    async def _handle_mcp_inner(self, request: Request) -> Response:
        rebinding_err = self._validate_host_and_origin(request, check_origin=True)
        if rebinding_err is not None:
            return rebinding_err

        auth_ctx, cred_fp, auth_err = self._authenticate(request)
        if auth_err is not None or auth_ctx is None or cred_fp is None:
            return auth_err  # type: ignore[return-value]

        allowed, retry_after = self.rate_limiter.allow(f"{auth_ctx.caller_id}:{cred_fp[:12]}")
        if not allowed:
            self._audit({"event": "RATE_LIMITED", "caller_id": auth_ctx.caller_id})
            return JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32002, "message": "Rate limit exceeded."}},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        self._prune_ephemeral_state()

        if request.method == "DELETE":
            sid = request.headers.get("mcp-session-id")
            if not sid or sid not in self.sessions:
                return JSONResponse({"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unknown or missing Mcp-Session-Id."}}, status_code=404)
            sess = self.sessions[sid]
            if sess["caller_id"] != auth_ctx.caller_id or sess["credential_fingerprint"] != cred_fp:
                return JSONResponse({"jsonrpc": "2.0", "error": {"code": -32001, "message": "Session belongs to another credential."}}, status_code=403)
            del self.sessions[sid]
            self._audit({"event": "SESSION_TERMINATED", "caller_id": auth_ctx.caller_id, "session_id": sid[:12]})
            return Response(status_code=204)

        if request.method == "GET":
            rid = self._req_id(request)
            self._audit({
                "event": "MCP_GET_NOT_ALLOWED",
                "request_id": rid,
                "method": "GET",
                "path": request.url.path,
                "caller_id": auth_ctx.caller_id,
                "status_code": 405,
            })
            return JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32000, "message": "Method Not Allowed: server does not offer a standalone GET SSE stream."}},
                status_code=405,
                headers={"Allow": "POST, DELETE", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
            )

        # Streaming bounded body read (enforced BEFORE buffering!)
        try:
            raw_body = await self._read_bounded_body(request, self.config.max_body_bytes)
        except BodyTooLargeError as exc:
            self._audit({"event": "BODY_TOO_LARGE", "caller_id": auth_ctx.caller_id})
            return JSONResponse({"jsonrpc": "2.0", "error": {"code": -32002, "message": str(exc)}}, status_code=413)
        except ValueError as exc:
            return JSONResponse({"jsonrpc": "2.0", "error": {"code": -32600, "message": str(exc)}}, status_code=400)

        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON payload."}}, status_code=400)

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return JSONResponse({"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 Request."}}, status_code=400)

        raw_params = msg.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return JSONResponse({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32602, "message": "Invalid params: expected JSON object."}}, status_code=400)

        method = msg["method"]
        req_id = msg.get("id")
        is_notification = "id" not in msg
        params = raw_params or {}

        if method == "initialize":
            if len(self.sessions) >= self.config.max_sessions:
                return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "Max active sessions reached."}}, status_code=503)
            client_proto = str(params.get("protocolVersion", DEFAULT_PROTOCOL_VERSION))
            negotiated = client_proto if client_proto in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            rid = self._req_id(request)
            tok_rec = self._oauth_tokens.get(cred_fp)
            grant_id = tok_rec.get("grant_id") if tok_rec else None
            sid = secrets.token_urlsafe(24)
            self.sessions[sid] = {
                "session_id": sid,
                "caller_id": auth_ctx.caller_id,
                "credential_fingerprint": cred_fp,
                "grant_id": grant_id,
                "protocol_version": negotiated,
                "state": "INITIALIZING",
                "created_at": time.monotonic(),
                "last_seen": time.monotonic(),
            }
            self._audit({
                "event": "INITIALIZE",
                "request_id": rid,
                "caller_id": auth_ctx.caller_id,
                "protocol_version": negotiated,
                "session_id": sid[:12],
            })
            resp_payload = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": f"{SERVER_VERSION}-patch11"},
                    "instructions": (
                        f"OIS PLATFORM Shared Execution Core remote MCP server (v{SERVER_VERSION}-patch11, profile={self.config.profile}). "
                        "Use list_capabilities and describe_capability for progressive discovery, and process_dataset / "
                        "get_data_summary / get_record_details for bounded, conflict-preserving data inspection."
                    ),
                },
            }
            return self._format_mcp_response(request, resp_payload, headers={"Mcp-Session-Id": sid, "MCP-Protocol-Version": negotiated})

        sid = request.headers.get("mcp-session-id")
        if not sid or sid not in self.sessions:
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Missing or expired Mcp-Session-Id. Call initialize first."}}, status_code=404 if sid else 400)
        sess = self.sessions[sid]
        if sess["caller_id"] != auth_ctx.caller_id or sess["credential_fingerprint"] != cred_fp:
            self._audit({"event": "SESSION_CREDENTIAL_MISMATCH", "caller_id": auth_ctx.caller_id, "session_id": sid[:12]})
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Session credential mismatch."}}, status_code=403)
        rid = self._req_id(request)
        sess["last_seen"] = time.monotonic()
        self._audit({
            "event": "SESSION_VALIDATED",
            "request_id": rid,
            "caller_id": auth_ctx.caller_id,
            "session_id": sid[:12],
            "method": method,
        })
        resp_headers = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": sess["protocol_version"]}

        proto_hdr = request.headers.get("mcp-protocol-version")
        if proto_hdr and proto_hdr not in SUPPORTED_PROTOCOL_VERSIONS:
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": f"Unsupported MCP-Protocol-Version header: '{proto_hdr}'."}}, status_code=400)

        if method == "notifications/initialized":
            sess["state"] = "READY"
            self._audit({"event": "SESSION_READY", "caller_id": auth_ctx.caller_id, "session_id": sid[:12]})
            return Response(status_code=202, headers=resp_headers) if is_notification else self._format_mcp_response(request, {"jsonrpc": "2.0", "id": req_id, "result": {}}, resp_headers)

        if method == "ping":
            return self._format_mcp_response(request, {"jsonrpc": "2.0", "id": req_id, "result": {}}, resp_headers)

        if sess["state"] != "READY":
            return self._format_mcp_response(request, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "Lifecycle violation: send notifications/initialized before calling operational methods."}}, resp_headers, status_code=400)

        if method == "tools/list":
            resp = self.adapter.handle_jsonrpc(msg, auth_context=auth_ctx)
            if "result" in resp and self.config.profile == "remote_safe":
                resp["result"]["tools"] = [t for t in resp["result"]["tools"] if t["name"] in SAFE_NON_DESTRUCTIVE_TOOLS]
            self._audit({"event": "TOOLS_LIST", "caller_id": auth_ctx.caller_id, "profile": self.config.profile})
            return self._format_mcp_response(request, resp, resp_headers)

        if method == "tools/call":
            tool_name = str((params or {}).get("name", ""))
            # Strict POSITIVE allowlist enforcement in `remote_safe` profile!
            if self.config.profile == "remote_safe" and tool_name not in SAFE_NON_DESTRUCTIVE_TOOLS:
                self._audit({"event": "SAFE_ALLOWLIST_DENIED", "caller_id": auth_ctx.caller_id, "tool": tool_name})
                return self._format_mcp_response(
                    request,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32003, "message": f"Tool '{tool_name}' is not in the 'remote_safe' positive allowlist."}},
                    resp_headers,
                )

            self._audit({
                "event": "TOOLS_CALL_DISPATCHED",
                "request_id": rid,
                "caller_id": auth_ctx.caller_id,
                "session_id": sid[:12],
                "tool": tool_name,
            })
            resp = self.adapter.handle_jsonrpc(msg, auth_context=auth_ctx)
            self._audit({
                "event": "TOOLS_CALL_ADAPTER_COMPLETED",
                "request_id": rid,
                "caller_id": auth_ctx.caller_id,
                "session_id": sid[:12],
                "tool": tool_name,
                "adapter_ok": "result" in resp,
            })
            if "error" in resp:
                return self._format_mcp_response(request, resp, resp_headers)
            structured = resp["result"]
            wrapped = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(structured, sort_keys=True)}],
                    "structuredContent": structured,
                    "isError": False,
                },
            }
            return self._format_mcp_response(request, wrapped, resp_headers)

        if method in ("resources/list", "resources/templates/list", "resources/read"):
            resp = self.adapter.handle_jsonrpc(msg, auth_context=auth_ctx)
            self._audit({"event": method.upper(), "caller_id": auth_ctx.caller_id, "ok": "result" in resp})
            return self._format_mcp_response(request, resp, resp_headers)

        return self._format_mcp_response(request, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: '{method}'"}}, resp_headers)

    def build_asgi_app(self) -> Any:
        routes = [
            Route("/healthz", self.handle_healthz, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource", self.handle_oauth_protected_resource, methods=["GET"]),
            Route(f"/.well-known/oauth-protected-resource{self.config.mcp_path}", self.handle_oauth_protected_resource, methods=["GET"]),
            Route("/.well-known/oauth-authorization-server", self.handle_oauth_auth_server_meta, methods=["GET"]),
            Route("/oauth/authorize", self.handle_oauth_authorize, methods=["GET", "POST"]),
            Route("/oauth/token", self.handle_oauth_token, methods=["POST"]),
            Route("/oauth/revoke", self.handle_oauth_revoke, methods=["POST"]),
            Route(self.config.mcp_path, self.handle_mcp, methods=["POST", "GET", "DELETE"]),
        ]
        starlette_app = Starlette(debug=False, routes=routes)
        parent = self

        async def audited_asgi_app(scope, receive, send):
            if scope["type"] != "http":
                await starlette_app(scope, receive, send)
                return

            rid = secrets.token_hex(6)
            scope.setdefault("state", {})["request_id"] = rid
            t0 = time.monotonic()
            raw_hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
            _, _, scheme_cat = _parse_auth_header(raw_hdrs.get("authorization", ""))
            method = scope.get("method", "")
            path = scope.get("path", "")

            parent._audit({
                "event": "HTTP_REQUEST_RECEIVED",
                "request_id": rid,
                "method": method,
                "path": path,
                "auth_scheme_category": scheme_cat,
            })

            status_box = {"status": None, "bytes": 0, "completed": False}

            async def tracked_send(message):
                if message["type"] == "http.response.start":
                    status_box["status"] = message.get("status")
                elif message["type"] == "http.response.body":
                    status_box["bytes"] += len(message.get("body", b""))
                await send(message)
                if message["type"] == "http.response.body" and not message.get("more_body", False):
                    status_box["completed"] = True

            try:
                await starlette_app(scope, receive, tracked_send)
            except Exception as exc:
                parent._audit({
                    "event": "HTTP_RESPONSE_DELIVERY_FAILED",
                    "request_id": rid,
                    "method": method,
                    "path": path,
                    "status_code": status_box["status"],
                    "response_bytes": status_box["bytes"],
                    "delivery_completed": False,
                    "error_type": type(exc).__name__,
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                })
                raise
            else:
                parent._audit({
                    "event": "HTTP_RESPONSE_DELIVERED",
                    "request_id": rid,
                    "method": method,
                    "path": path,
                    "status_code": status_box["status"],
                    "response_bytes": status_box["bytes"],
                    "delivery_completed": status_box["completed"],
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                })

        return audited_asgi_app
