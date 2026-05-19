# CLAUDE.md — eip-mcp

## Overview

Python MCP server that exposes the Exploit Intelligence Platform to AI assistants via the Model Context Protocol. Installed via pip/pipx as `eip-mcp`; connects to `https://exploit-intel.com` over HTTPS. Ships 17 tools and 6 MCP prompts covering vulnerability search, exploit browsing, stack auditing, Nuclei templates, and pentest finding generation.

**MCP Prompts:** `investigate-cve`, `audit-stack`, `pentest-finding`, `threat-landscape`, `exploit-analysis`, `trending-threats` — defined in `server.py` alongside tools.

Supports two transports:
- **stdio** (default) — used by Cursor, Claude Desktop, and most MCP clients
- **Streamable HTTP** — for remote/multi-client deployments

### Key Paths

| Path | Purpose |
|---|---|
| `eip_mcp/server.py` | MCP server entry point — all tool + prompt definitions wired to handlers |
| `eip_mcp/api_client.py` | HTTP client for EIP API — sync, hardcoded base URL, TLS enforced |
| `eip_mcp/validators.py` | Strict input validation — all tool params validated before API calls |
| `eip_mcp/formatters.py` | Format API responses into AI-friendly plain text |
| `eip_mcp/__init__.py` | Package version (`__version__`) |
| `eip_mcp/__main__.py` | `python -m eip_mcp` entry point |
| `pyproject.toml` | Project metadata, dependencies, entry point (`eip-mcp` → `eip_mcp.server:main`) |
| `server.json` | MCP registry manifest (LobeHub, MCP Hub) |
| `tests/` | Integration tests against the live HTTP transport |
| `packaging/deb/` | Docker-based `.deb` packaging for Kali/Debian/Ubuntu |
| `scripts/bump_version.py` | Version bump script — updates `pyproject.toml`, `__init__.py`, `server.json` |
| `.github/workflows/release.yml` | GitHub Actions CI — builds PyPI + .debs, publishes on tag push |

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

### CLI Arguments

| Flag | Default | Purpose |
|---|---|---|
| `--transport` | `stdio` | `stdio` or `streamable-http` |
| `--host` | `127.0.0.1` | Bind address (HTTP transport only) |
| `--port` | `8080` | Bind port (HTTP transport only) |
| `--stateless` | `false` | Disable session tracking (for horizontal scaling) |
| `--version` / `-V` | — | Print version and exit |

### Environment Variables

All CLI flags have `EIP_MCP_` prefixed env var equivalents (`EIP_MCP_TRANSPORT`, `EIP_MCP_HOST`, `EIP_MCP_PORT`, `EIP_MCP_STATELESS`).

| Variable | Default | Purpose |
|---|---|---|
| `EIP_API_KEY` | none | Forward `X-API-Key` to custom upstreams that expect it |
| `EIP_MCP_MAX_CALLS` | `60` | Rate limit: max tool calls per window |
| `EIP_MCP_CALL_PERIOD_SECONDS` | `60.0` | Rate limit: sliding window duration in seconds |
| `EIP_MCP_MAX_CONCURRENCY` | `4` | Max concurrent tool calls |
| `EIP_MCP_ALLOWED_HOSTS` | none | DNS-rebinding allowlist for HTTP transport |
| `EIP_MCP_ALLOWED_ORIGINS` | none | CORS origins for HTTP transport |

## Development Workflow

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

1. Add the API method in `api_client.py` if calling a new endpoint
2. Add input validation constants/functions in `validators.py`
3. Add a response formatter in `formatters.py`
4. Register the tool in `server.py` `TOOLS = [...]`: must include `name`, `description`, `inputSchema`, **and** `annotations=_ro_annotations("Human Title")`. Read-only annotations are required so MCP clients can batch/cache/parallelize correctly — see `_ro_annotations` near the top of `TOOLS`.
5. **Mirror validator constraints in `inputSchema`.** Bounds (`minimum`/`maximum`/`default`), regex (`pattern`), length caps (`maxLength`), and enum allowlists (`enum`) must match what `validators.py` enforces. Without this, agents discover bounds by failing tool calls. Reusable fragments at the top of `TOOLS`: `_PAGE_SCHEMA`, `_per_page_schema(...)`, `_CVE_OR_EIP_PATTERN`, `_CVE_ID_PATTERN`, `_DATE_PATTERN`, `_CWE_PATTERN`. Pull `enum` lists from `validators._SOURCES` / `_LLM_CLASSIFICATIONS` / `_COMPLEXITIES` / `_RELIABILITIES` so they can't drift.
6. Add a `call_tool()` branch in `server.py` `_dispatch()`
7. Update the `_INSTRUCTIONS` string in `server.py` so AI clients discover the new tool
8. Update the tool count in `README.md` and in `CLAUDE.md`
9. Update `server.json` description if the tool count changes
10. Add or update regression tests in `tests/test_tool_schema_and_annotations.py` (annotations + schema parity) and `tests/test_mcp_tools.py` when the change affects live MCP behavior

### Changing Validation Rules

`validators.py` defines all enum allowlists (severities, sources, attack types, etc.). Keep these in sync with the backend API — drift causes silent filter failures.

### Naming Conventions

Naming is enforced by ruff's pep8-naming ruleset (`N`) — `ruff check eip_mcp tests scripts` will fail CI on violations.

| Construct | Convention | Example |
|---|---|---|
| Modules / packages | `lower_snake_case` | `eip_mcp`, `api_client.py` |
| Classes | `PascalCase` | `APIError`, `ValidationError`, `_BodySizeLimitMiddleware` |
| Functions and methods | `lower_snake_case` (verb-led) | `validate_cve_id`, `format_vuln_detail`, `_run_http_server` |
| Tool handlers in `server.py` | `_tool_*` (private helper, wired to its MCP tool through `_dispatch()`); name doesn't have to be a literal mirror — several are abbreviated (`get_vulnerability` -> `_tool_get_vuln`, `get_platform_stats` -> `_tool_stats`) | `_tool_search`, `_tool_audit_stack`, `_tool_get_vuln`, `_tool_stats` |
| API client functions in `api_client.py` | `<verb>_<resource>` | `search_vulns`, `get_exploit_code` |
| Formatters in `formatters.py` | `format_<thing>` (public) or `_<verb>_<thing>` (helper) | `format_search_results`, `_append_analysis_summary` |
| Validators in `validators.py` | `validate_<field>` (public) | `validate_cve_id`, `validate_query` |
| Local variables and parameters | `lower_snake_case` | `cve_id`, `per_page` |
| Module-level constants | `UPPER_SNAKE_CASE` (optionally `_`-prefixed for private) | `MAX_CODE_SIZE`, `_SOURCES`, `_CVE_ID_PATTERN`, `_INSTRUCTIONS` |
| Private / internal symbols | leading underscore | `_dispatch`, `_PAGE_SCHEMA`, `_ro_annotations` |
| Type variables | `PascalCase`, single short capital preferred | `T`, `Tool` |
| Environment variables | `EIP_*` for the API, `EIP_MCP_*` for the server | `EIP_API_KEY`, `EIP_MCP_MAX_CALLS` |
| MCP tool names (wire) | `lower_snake_case`; mapped to a `_tool_*` handler via `_dispatch()` (the handler name is not required to be identical) | `search_vulnerabilities`, `audit_stack`, `get_platform_stats` |
| MCP prompt names (wire) | `kebab-case` | `investigate-cve`, `audit-stack` |
| Tests | `tests/test_<area>.py` with `test_<behavior>` functions | `tests/test_mcp_tools.py::test_search_vulnerabilities_returns_results` |
| Branches | `EXP-<issue-id>[-short-slug]` | `EXP-readiness-naming` |

### Cyclomatic Complexity

Per-function cyclomatic complexity is capped at **15** via ruff's `C90`
(mccabe) ruleset — `ruff check eip_mcp tests scripts` fails CI when a
function exceeds it.  Tests are exempt (diagnostic report helpers like
`print_report` are linear render code; see the `C901` entry in
`[tool.ruff.lint.per-file-ignores]`).

When a function grows past the threshold:

1. Look for **independent rendering sections** (e.g. each `if section:
   lines.append(...)` block) and lift them into named `_section_lines()`
   helpers that return `list[str]`.
2. Look for **repeated `if args.get(X): params[X] = validate_X(args[X])`
   patterns** and drive them with a declarative spec + a shared
   `_apply_field_spec()` helper (see `_VULN_SEARCH_FIELDS` and
   `_EXPLOIT_SEARCH_FIELDS` in `server.py`).
3. Look for **dispatch chains** and replace them with a lookup table
   (see `_TOOLS_WITH_ARGS` / `_TOOLS_NO_ARGS` and `_dispatch()` in
   `server.py`).

Inner functions and inner classes contribute to the enclosing
function's complexity — prefer module-level helpers and middleware
classes over nested definitions when the parent function is close to
the cap.

### File Size Limits

Tracked file size is enforced by `scripts/check_file_sizes.py`, run on
every PR by the `large-files` job in `.github/workflows/lint.yml` and
runnable locally via `make check-file-sizes`.  Three caps apply:

| Cap | Threshold | Rationale |
|---|---|---|
| `eip_mcp/`, `tests/`, `scripts/` Python module line count | **2500 lines** | Single-module navigability for humans and AI agents.  Split into responsibility-scoped modules before crossing this. |
| Any text file (`.py`, `.md`, `.toml`, `.yml`, `.yaml`, `.json`, `.cfg`, `.ini`, `.txt`) byte size | **200 KiB** | Catches accidental commits of API dumps, vendored sources, or fixture blobs. |
| Any tracked file (any extension) byte size | **1 MiB** | Anything bigger belongs in Git LFS or an external store, not the regular tree. |

`.gitattributes` reserves Git LFS for common binary patterns (`*.png`,
`*.zip`, `*.deb`, `*.whl`, …) so if a large binary asset ever does
need to be committed, you can `git lfs install && git lfs track <path>`
and check it in without breaking the 1 MiB cap.  The byte caps (text
and binary) are evaluated against the **index pointer-blob size** for
any path whose `filter` attribute is `lfs`, so a 5 MiB LFS asset
passes whilst the same 5 MiB file committed without LFS would not.
The Python line cap is unaffected and still applies to first-party
`.py` sources.

If a file genuinely needs to be larger (and LFS is not appropriate),
raise the corresponding threshold in `scripts/check_file_sizes.py`
with a one-line rationale in the commit message.

### Running Tests

Default regression tests:

```bash
PYTHONPATH=. pytest tests
```

Live integration tests run against the HTTP transport and are skipped unless `--base-url` is supplied. Start the server first:

```bash
eip-mcp --transport streamable-http --port 8080
```

Then in another terminal:

```bash
PYTHONPATH=. pytest tests/test_mcp_tools.py --base-url http://127.0.0.1:8080/mcp/
python3 tests/test_mcp_tools.py --base-url http://127.0.0.1:8080/mcp/
python3 tests/test_mcp_timing.py --base-url http://127.0.0.1:8080/mcp/
```

Requires network access; may be rate-limited. Run before PRs touching tools or validation.

## Architecture

```
AI client (Cursor / Claude Desktop / etc.)
         │
         │  stdio or Streamable HTTP (MCP protocol)
         ▼
  eip_mcp/server.py        ← tool + prompt definitions, rate limiter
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

Rate limiting is enforced server-side via a sliding-window limiter in `server.py` (configurable via `EIP_MCP_MAX_CALLS` / `EIP_MCP_CALL_PERIOD_SECONDS`). Exploit code is capped at 50KB. Query strings are max 200 chars; other strings max 100 chars. Null bytes and control characters are rejected.

## Deploy

Version is bumped in three files atomically:

```bash
python3 scripts/bump_version.py 0.4.0
# updates pyproject.toml, eip_mcp/__init__.py, server.json
```

### Release Workflows

| Command | What it does |
|---|---|
| `make tag-release VERSION=X.Y.Z` | Bump, commit, tag, push. **GitHub Actions** builds PyPI + .debs (7 distros x amd64/arm64), publishes to PyPI, creates GitHub Release, uploads to APT repo. **Preferred.** |
| `make release VERSION=X.Y.Z` | Legacy local path. Do not use for the canonical release flow; the repo is hosted on GitHub and `tag-release` is the supported path. |
| `make pypi-release VERSION=X.Y.Z` | PyPI-only: bump, build, validate, upload. No git push, no .debs. |

### .deb Builds

```bash
make deb                  # build all distros
make deb DISTRO=kali      # build one distro
```

Supported distros: `ubuntu-jammy`, `ubuntu-noble`, `ubuntu-plucky`, `ubuntu-questing`, `debian-bookworm`, `debian-trixie`, `kali`. CI builds both amd64 and arm64.

### Distribution Channels

- **PyPI** — `pip install eip-mcp` / `pipx install eip-mcp`
- **APT repo** — `repo.exploit-intel.com` (Kali/Debian/Ubuntu native packages)
- **Remote MCP** — `https://mcp.exploit-intel.com/mcp` (Streamable HTTP; no local install needed). Production runs **`--stateless`** behind Apache + Cloudflare on a single host (`eip-mcp-public`, systemd unit `eip-mcp.service`). Stateless was chosen because every tool is a read-only call and the server advertises `tools.listChanged: false` / `prompts.listChanged: false` — so there's no per-session state worth losing on restart. **Don't switch the prod deployment back to stateful** without re-validating: in stateful mode every `systemctl restart eip-mcp` (i.e. every redeploy) invalidates all live `Mcp-Session-Id`s and connected clients hit `404 "Session not found"` on their next call until they re-initialize.

## Common Pitfalls

- The `search_exploits` tool has **no free-text query**. Structured filters only (`source`, `language`, `cve`, `vendor`, etc.). Passing `query=` there will fail validation.
- `search_exploits` **requires at least one real filter** — calling it with only `page`, `per_page`, or `sort` raises `ValidationError`. You cannot browse all exploits without a filter.
- `search_exploits` sort only accepts `newest` or `stars_desc`. This is different from `search_vulnerabilities` sort which accepts `newest`, `oldest`, `cvss_desc`, `score_desc`, `epss_desc`, `relevance`, plus server-normalized aliases like `published_newest`.
- CVSS display now prefers v3, then falls back to v4. Tool consumers should not assume `cvss_v3_score` is the only visible score family.
- `search_vulnerabilities` now has two score lanes:
  - legacy `min_cvss` / `cvss_desc` = v3-only
  - explicit `min_score` + `score_version=v3|v4|effective` + `sort=score_desc`
- `search_vulnerabilities` has a free-text `query=` param. Start here for product research.
- When adding new enum values (sources, attack types), update both `validators.py` **and** the tool description in `server.py` so the AI client sees the correct options.
- `validate_attack_type` does **case remapping** (`rce` → `RCE`, `sqli` → `SQLi`, etc.) before sending to the API. This is unique among validators — other enum validators do not remap.
- `validate_language` has **no allowlist** (unlike all other enum validators) because there are too many languages. It only validates string length and format.
- The HTTP transport requires `pip install eip-mcp[http]` for the optional Starlette/uvicorn deps.
- `api_client.py` sets `trust_env=False` on the httpx client — `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` environment variables are **silently ignored**. Developers behind corporate proxies will get connection failures with no obvious explanation.
- **Streamable HTTP sessions are in-process memory only.** In stateful mode (the SDK default) any process restart wipes every live session — clients with a held `Mcp-Session-Id` get `404 "Session not found"` on their next request. The 30-min idle timeout (`session_idle_timeout=1800.0` in `_run_http_server`) drops sessions the same way. Production runs `--stateless` to avoid this entirely; if you run a stateful HTTP deploy, plan for re-initialize-on-restart in your client.
- **`--stateless` is safe for this server.** It does NOT lose any feature in use — eip-mcp advertises `listChanged: false` for both tools and prompts and has no server-initiated notifications. The only thing stateless gives up is MCP session resumability for interrupted SSE streams, which we don't rely on.
- `_SOURCES` in `validators.py` must mirror the values the eip-server actually emits. Current set includes `patchapalooza` (added in 0.4.0). When the backend adds a new source (check `eip-server/src/ingest/`), add it here AND in the `enum` of `search_exploits.source` AND in the `search_exploits` description string — the audit is in `tests/test_tool_schema_and_annotations.py`.
- `format_vuln_detail` and `format_finding` are wrapped in `formatters._cap_output` (60 KB hard cap). Per-section truncations inside the formatters keep typical detail views well under the cap; the cap is a safety net for pathological CVEs (hundreds of exploits) and prevents the agent context from being blown out by a single tool call.
