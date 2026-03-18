# CLAUDE.md — eip-mcp

## Overview

Python MCP server that exposes the Exploit Intelligence Platform to AI assistants via the Model Context Protocol. Installed via pip/pipx as `eip-mcp`; connects to `https://exploit-intel.com` over HTTPS. Ships 17 tools covering vulnerability search, exploit browsing, stack auditing, Nuclei templates, and pentest finding generation.

Supports two transports:
- **stdio** (default) — used by Cursor, Claude Desktop, and most MCP clients
- **Streamable HTTP** — for remote/multi-client deployments

**Key Paths**

| Path | Purpose |
|---|---|
| `eip_mcp/server.py` | MCP server entry point — all 17 tool definitions wired to handlers |
| `eip_mcp/api_client.py` | HTTP client for EIP API — sync, hardcoded base URL, TLS enforced |
| `eip_mcp/validators.py` | Strict input validation — all tool params validated before API calls |
| `eip_mcp/formatters.py` | Format API responses into AI-friendly plain text |
| `eip_mcp/__init__.py` | Package version (`__version__`) |
| `pyproject.toml` | Project metadata, dependencies, entry point (`eip-mcp` → `server:main`) |
| `server.json` | MCP registry manifest (LobeHub, MCP Hub) |
| `tests/` | Integration tests against the live HTTP transport |
| `packaging/deb/` | Docker-based `.deb` packaging for Kali/Debian/Ubuntu |
| `scripts/bump_version.py` | Version bump script — updates `pyproject.toml`, `__init__.py`, `server.json` |

## Setup

```bash
# Dev install (editable)
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[http]"   # includes uvicorn + starlette for HTTP transport

# Run stdio (default)
eip-mcp

# Run Streamable HTTP
eip-mcp --transport streamable-http --port 8080
```

Optional: set `EIP_API_KEY` in the environment for higher rate limits.

## Usage

All changes go through a branch + PR. Never push to main directly.

```bash
git checkout -b EXP-<issue-id>
# make changes
git add <files>
git commit -m "feat/fix: description (EXP-NNN)"
git push -u origin EXP-<issue-id>
# open PR → QAGuy reviews and merges
```

### Adding a New Tool

1. Add input validation constants/functions in `validators.py`
2. Add a response formatter in `formatters.py`
3. Register the tool in `server.py`: add to `list_tools()` handler and add a `call_tool()` branch
4. Update the tool count in `README.md` (currently "17 tools")
5. Update `server.json` description if the tool count changes
6. Add integration test in `tests/test_mcp_tools.py`

### Changing Validation Rules

`validators.py` defines all enum allowlists (severities, sources, attack types, etc.). Keep these in sync with the backend API — drift causes silent filter failures.

### Running Tests

Integration tests run against the live HTTP transport. Start the server first:

```bash
eip-mcp --transport streamable-http --port 8080
```

Then in another terminal:

```bash
python3 tests/test_mcp_tools.py
python3 tests/test_tool_search_boolean_filters.py
python3 tests/test_mcp_timing.py
```

These hit the real EIP API — they require network access and may be rate-limited. Run them before submitting a PR that touches tool definitions or validation.

## Architecture

```
AI client (Cursor / Claude Desktop / etc.)
         │
         │  stdio or Streamable HTTP (MCP protocol)
         ▼
  eip_mcp/server.py        ← 17 MCP tool definitions + rate limiter
         │
  eip_mcp/validators.py    ← Input validation (regex, enums, bounds)
         │
  eip_mcp/api_client.py    ← httpx client → https://exploit-intel.com/api/v1/…
         │
  eip_mcp/formatters.py    ← Plain-text response formatting for LLM consumption
```

All tool handlers in `server.py` follow the same pattern:
1. Validate params via `validators.py` (raises `ValidationError` on bad input)
2. Call `api_client.py` (raises `APIError` on non-2xx)
3. Format response via `formatters.py`
4. Return `TextContent` list

Rate limiting is enforced server-side via a token-bucket in `server.py` (configurable per-minute limit). Exploit code is capped at 50KB. All strings are max 200 chars; null bytes and control characters rejected.

## Deploy

Releases are cut with `make release VERSION=X.Y.Z` or `make tag-release VERSION=X.Y.Z` (Jenkins CI builds the rest). The version is bumped in three files atomically:

```bash
python3 scripts/bump_version.py 0.4.0
# updates pyproject.toml, eip_mcp/__init__.py, server.json
```

Distribution channels:
- **PyPI** — `pip install eip-mcp` / `pipx install eip-mcp`
- **APT repo** — `repo.exploit-intel.com` (Kali/Debian/Ubuntu native packages)
- **Remote MCP** — `https://mcp.exploit-intel.com/mcp` (Streamable HTTP; no local install needed)

## Common Pitfalls

- The `search_exploits` tool has **no free-text query**. Structured filters only (`source`, `language`, `cve`, `vendor`, etc.). Passing `query=` there will fail validation.
- `search_vulnerabilities` has a free-text `query=` param. Start here for product research.
- When adding new enum values (sources, attack types), update both `validators.py` **and** the tool description in `server.py` so the AI client sees the correct options.
- The HTTP transport requires `pip install eip-mcp[http]` for the optional Starlette/uvicorn deps.
