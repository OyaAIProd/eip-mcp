"""HTTP client for the EIP API — used by MCP tool handlers.

All methods are synchronous (MCP tool handlers run in sync context).
Timeouts, TLS verification, and base URL are hardcoded for security.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

API_BASE_URL = "https://exploit-intel.com"
USER_AGENT = "eip-mcp/0.1.0"
TIMEOUT = httpx.Timeout(connect=10.0, read=30.0, write=10.0, pool=10.0)


class APIError(Exception):
    """Raised on non-2xx responses."""

    def __init__(self, status_code: int, message: str):
        self.status_code = status_code
        self.message = message
        super().__init__(message)


def _headers() -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    api_key = os.environ.get("EIP_API_KEY")
    if api_key:
        headers["X-API-Key"] = api_key
    return headers


def _url(path: str) -> str:
    return f"{API_BASE_URL}{path}"


def _handle(resp: httpx.Response) -> dict[str, Any]:
    if resp.status_code == 404:
        raise APIError(404, "Not found")
    if resp.status_code == 429:
        retry = resp.headers.get("Retry-After", "60")
        raise APIError(429, f"Rate limited. Retry after {retry}s.")
    if resp.status_code >= 400:
        raise APIError(resp.status_code, f"API error: HTTP {resp.status_code}")
    return resp.json()


# ---------------------------------------------------------------------------
# API methods
# ---------------------------------------------------------------------------

def search_vulns(params: dict[str, Any]) -> dict[str, Any]:
    """Search vulnerabilities. Returns raw API response dict."""
    clean = {k: v for k, v in params.items() if v is not None}
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url("/api/v1/vulns"), params=clean)
    return _handle(resp)


def get_vuln_detail(cve_id: str) -> dict[str, Any]:
    """Get full vulnerability detail. Returns raw API response dict."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url(f"/api/v1/vulns/{cve_id}"))
    return _handle(resp)


def list_exploit_files(exploit_id: int) -> list[dict[str, Any]]:
    """List files in an exploit archive."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url(f"/api/v1/exploits/{exploit_id}/files"))
    data = _handle(resp)
    return data.get("files", [])


def get_exploit_code(exploit_id: int, file_path: str) -> str:
    """Get source code content for a file in an exploit."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url(f"/api/v1/exploits/{exploit_id}/code"), params={"file": file_path})
    data = _handle(resp)
    return data.get("content", "")


def get_stats() -> dict[str, Any]:
    """Get platform-wide statistics."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url("/api/v1/stats"))
    return _handle(resp)


def get_health() -> dict[str, Any]:
    """Get health check info."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url("/api/v1/health"))
    return _handle(resp)


def search_exploits(params: dict[str, Any]) -> dict[str, Any]:
    """Search/browse exploits with filters."""
    clean = {k: v for k, v in params.items() if v is not None}
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url("/api/v1/exploits"), params=clean)
    return _handle(resp)


def list_authors(params: dict[str, Any]) -> dict[str, Any]:
    """List exploit authors."""
    clean = {k: v for k, v in params.items() if v is not None}
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url("/api/v1/authors"), params=clean)
    return _handle(resp)


def get_author(name: str) -> dict[str, Any]:
    """Get author profile with their exploits."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url(f"/api/v1/authors/{name}"))
    return _handle(resp)


def list_cwes() -> dict[str, Any]:
    """List CWE categories with vuln counts."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url("/api/v1/cwe"))
    return _handle(resp)


def get_cwe(cwe_id: str) -> dict[str, Any]:
    """Get CWE detail."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url(f"/api/v1/cwe/{cwe_id}"))
    return _handle(resp)


def list_vendors() -> dict[str, Any]:
    """List vendors with vuln counts."""
    with httpx.Client(timeout=TIMEOUT, headers=_headers(), follow_redirects=True) as c:
        resp = c.get(_url("/api/v1/vendors"))
    return _handle(resp)
