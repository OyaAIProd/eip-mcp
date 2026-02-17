"""MCP server for the Exploit Intelligence Platform.

Exposes vulnerability and exploit intelligence to AI assistants via
the Model Context Protocol (stdio transport).

Usage:
    python -m eip_mcp.server
"""

from __future__ import annotations

import asyncio
import logging
import sys
from typing import Any

import mcp.server.stdio
from mcp import types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from eip_mcp import __version__
from eip_mcp import api_client
from eip_mcp import formatters
from eip_mcp import validators
from eip_mcp.validators import ValidationError

logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
logger = logging.getLogger("eip-mcp")

server = Server("eip-mcp")

# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    types.Tool(
        name="search_vulnerabilities",
        description=(
            "Search the Exploit Intelligence Platform for vulnerabilities (CVEs). "
            "Returns a list of matching CVEs with CVSS scores, EPSS exploitation "
            "probability, exploit counts, and CISA KEV status. Supports full-text "
            "search, severity/vendor/product/ecosystem/CWE filters, and CVSS/EPSS "
            "thresholds. Use this for broad searches like 'apache vulnerabilities' "
            "or filtered queries like 'critical Fortinet CVEs with exploits'. "
            "Examples: query='apache httpd' with has_exploits=true; "
            "vendor='fortinet' with severity='critical' and is_kev=true sorted by epss_desc; "
            "cwe='89' with min_cvss=9 for critical SQL injection CVEs."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords (e.g. 'apache httpd', 'log4j'). Optional if filters are provided."},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Filter by severity level"},
                "has_exploits": {"type": "boolean", "description": "Only return CVEs with public exploit code"},
                "is_kev": {"type": "boolean", "description": "Only return CISA Known Exploited Vulnerabilities"},
                "has_nuclei": {"type": "boolean", "description": "Only return CVEs with Nuclei scanner templates"},
                "vendor": {"type": "string", "description": "Filter by vendor name (e.g. 'microsoft', 'fortinet')"},
                "product": {"type": "string", "description": "Filter by product name (e.g. 'exchange', 'pan-os')"},
                "ecosystem": {"type": "string", "enum": ["npm", "pip", "maven", "go", "crates", "nuget", "rubygems", "composer"], "description": "Filter by package ecosystem"},
                "cwe": {"type": "string", "description": "Filter by CWE ID (e.g. '79' or 'CWE-79')"},
                "min_cvss": {"type": "number", "description": "Minimum CVSS score (0-10)"},
                "min_epss": {"type": "number", "description": "Minimum EPSS score (0-1)"},
                "sort": {"type": "string", "enum": ["newest", "oldest", "cvss_desc", "epss_desc", "relevance"], "description": "Sort order (default: newest)"},
                "per_page": {"type": "integer", "description": "Results per page (1-25, default: 10)"},
            },
        },
    ),
    types.Tool(
        name="get_vulnerability",
        description=(
            "Get a full intelligence brief for a specific CVE. Returns detailed "
            "information including CVSS score and vector, EPSS exploitation probability, "
            "CISA KEV status, description, affected products, ranked exploits (grouped "
            "by Metasploit modules, verified ExploitDB, GitHub PoCs, and trojans), "
            "Nuclei scanner templates with recon dorks, alternate identifiers, and "
            "references. Use this when you need deep detail on a specific vulnerability. "
            "Exploits are ranked by quality: Metasploit modules first (peer-reviewed), "
            "then verified ExploitDB, then GitHub by stars. Trojans are flagged at the bottom."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE identifier (e.g. 'CVE-2024-3400')"},
            },
            "required": ["cve_id"],
        },
    ),
    types.Tool(
        name="get_exploit_code",
        description=(
            "Retrieve the source code of a specific exploit by its exploit ID. "
            "Returns syntax-highlighted code from the exploit archive. If no file_path "
            "is specified, auto-selects the most relevant code file. Use this to "
            "analyze exploit mechanics, understand attack techniques, or review PoC code. "
            "Get the exploit_id from a get_vulnerability result (listed in the exploits section)."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "exploit_id": {"type": "integer", "description": "Exploit ID (from search or vulnerability detail results)"},
                "file_path": {"type": "string", "description": "Specific file path to view (optional — auto-selects if omitted)"},
            },
            "required": ["exploit_id"],
        },
    ),
    types.Tool(
        name="get_nuclei_templates",
        description=(
            "Get Nuclei scanner templates and recon dorks for a CVE. Returns template "
            "metadata, severity, verification status, tags, and ready-to-use Shodan, "
            "FOFA, and Google dork queries for target identification. Use this to plan "
            "scanning or reconnaissance for a specific vulnerability."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE identifier (e.g. 'CVE-2024-27198')"},
            },
            "required": ["cve_id"],
        },
    ),
    types.Tool(
        name="get_platform_stats",
        description=(
            "Get platform-wide statistics from the Exploit Intelligence Platform. "
            "Returns total counts of vulnerabilities, exploits, KEV entries, Nuclei "
            "templates, vendors, and authors, plus the last data update timestamp."
        ),
        inputSchema={"type": "object", "properties": {}},
    ),
    types.Tool(
        name="check_health",
        description=(
            "Check the EIP API health and data freshness. Returns database status "
            "and timestamps for each of the 11 ingestion sources (NVD, KEV, EPSS, "
            "ExploitDB, GitHub, Metasploit, etc.)."
        ),
        inputSchema={"type": "object", "properties": {}},
    ),
    types.Tool(
        name="audit_stack",
        description=(
            "Audit a technology stack for exploitable vulnerabilities. Accepts a "
            "comma-separated list of technologies (max 5) and searches for critical/ "
            "high severity CVEs with public exploits for each one, sorted by EPSS "
            "exploitation probability. Use this when a user describes their "
            "infrastructure and wants to know what to patch first. "
            "Example: technologies='nginx, postgresql, node.js' returns a risk-sorted "
            "list of exploitable CVEs grouped by technology."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "technologies": {
                    "type": "string",
                    "description": "Comma-separated list of technologies (e.g. 'nginx, postgresql, node.js'). Max 5.",
                },
            },
            "required": ["technologies"],
        },
    ),
    types.Tool(
        name="generate_finding",
        description=(
            "Generate a pentest report finding in Markdown format for a specific CVE. "
            "Fetches full vulnerability detail and formats it as a professional finding "
            "with severity, CVSS, description, affected products, exploit availability, "
            "and references. Optionally include the target system tested and tester notes. "
            "The output is ready to paste into a pentest report. "
            "Example: cve_id='CVE-2024-3400', target='fw.corp.example.com', "
            "notes='Confirmed RCE via GlobalProtect gateway'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE identifier (e.g. 'CVE-2024-3400')"},
                "target": {"type": "string", "description": "Target system tested (e.g. 'fw.corp.example.com'). Optional."},
                "notes": {"type": "string", "description": "Tester notes to include in the finding. Optional."},
            },
            "required": ["cve_id"],
        },
    ),
]


@server.list_tools()
async def handle_list_tools() -> list[types.Tool]:
    return TOOLS


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
    """Route tool calls to handlers with validation and error handling."""
    args = arguments or {}
    try:
        result = _dispatch(name, args)
        return [types.TextContent(type="text", text=result)]
    except ValidationError as exc:
        return [types.TextContent(type="text", text=f"Validation error: {exc}")]
    except api_client.APIError as exc:
        if exc.status_code == 404:
            return [types.TextContent(type="text", text=f"Not found: {args.get('cve_id', args.get('exploit_id', '?'))}")]
        if exc.status_code == 429:
            return [types.TextContent(type="text", text=f"Rate limited by the EIP API. {exc.message}")]
        return [types.TextContent(type="text", text=f"API error: {exc.message}")]
    except Exception as exc:
        logger.exception("Unexpected error in tool %s", name)
        return [types.TextContent(type="text", text=f"Internal error processing request. Please try again.")]


# ---------------------------------------------------------------------------
# Tool dispatch
# ---------------------------------------------------------------------------

def _dispatch(name: str, args: dict[str, Any]) -> str:
    if name == "search_vulnerabilities":
        return _tool_search(args)
    elif name == "get_vulnerability":
        return _tool_get_vuln(args)
    elif name == "get_exploit_code":
        return _tool_get_code(args)
    elif name == "get_nuclei_templates":
        return _tool_get_nuclei(args)
    elif name == "get_platform_stats":
        return _tool_stats()
    elif name == "check_health":
        return _tool_health()
    elif name == "audit_stack":
        return _tool_audit_stack(args)
    elif name == "generate_finding":
        return _tool_generate_finding(args)
    else:
        raise ValidationError(f"Unknown tool: {name}")


# ---------------------------------------------------------------------------
# Core tool handlers
# ---------------------------------------------------------------------------

def _tool_search(args: dict) -> str:
    params: dict[str, Any] = {}
    if "query" in args and args["query"]:
        params["q"] = validators.validate_query(args["query"])
    if "severity" in args and args["severity"]:
        params["severity"] = validators.validate_severity(args["severity"])
    if args.get("has_exploits"):
        params["has_exploits"] = True
    if args.get("is_kev"):
        params["is_kev"] = True
    if args.get("has_nuclei"):
        params["has_nuclei"] = True
    if "vendor" in args and args["vendor"]:
        params["vendor"] = validators.validate_vendor(args["vendor"])
    if "product" in args and args["product"]:
        params["product"] = validators.validate_product(args["product"])
    if "ecosystem" in args and args["ecosystem"]:
        params["ecosystem"] = validators.validate_ecosystem(args["ecosystem"])
    if "cwe" in args and args["cwe"]:
        params["cwe"] = validators.validate_cwe(args["cwe"])
    if "min_cvss" in args and args["min_cvss"] is not None:
        params["min_cvss"] = validators.validate_cvss(args["min_cvss"])
    if "min_epss" in args and args["min_epss"] is not None:
        params["min_epss"] = validators.validate_epss(args["min_epss"])
    if "sort" in args and args["sort"]:
        params["sort"] = validators.validate_sort(args["sort"])
    if "per_page" in args and args["per_page"] is not None:
        params["per_page"] = validators.validate_per_page(args["per_page"])
    else:
        params["per_page"] = 10

    if not params or (len(params) == 1 and "per_page" in params):
        raise ValidationError("Provide a search query or at least one filter.")

    data = api_client.search_vulns(params)
    return formatters.format_search_results(data)


def _tool_get_vuln(args: dict) -> str:
    cve_id = validators.validate_cve_id(args.get("cve_id", ""))
    data = api_client.get_vuln_detail(cve_id)
    return formatters.format_vuln_detail(data)


def _tool_get_code(args: dict) -> str:
    exploit_id = validators.validate_exploit_id(args.get("exploit_id", ""))
    file_path = args.get("file_path")

    if file_path:
        file_path = validators.validate_file_path(file_path)
    else:
        # Auto-select: list files and pick the best one
        files = api_client.list_exploit_files(exploit_id)
        if not files:
            return f"No code files found for exploit {exploit_id}."
        file_path = _pick_main_file(files)
        if not file_path:
            return formatters.format_exploit_files(files, exploit_id) + "\n\nSpecify file_path to view a specific file."

    code = api_client.get_exploit_code(exploit_id, file_path)
    return formatters.format_exploit_code(code, file_path)


def _tool_get_nuclei(args: dict) -> str:
    cve_id = validators.validate_cve_id(args.get("cve_id", ""))
    data = api_client.get_vuln_detail(cve_id)
    templates = data.get("nuclei_templates") or []
    if not templates:
        return f"No Nuclei templates found for {cve_id}."
    return formatters.format_nuclei_templates(templates, header=True)


def _tool_stats() -> str:
    data = api_client.get_stats()
    return formatters.format_stats(data)


def _tool_health() -> str:
    data = api_client.get_health()
    return formatters.format_health(data)


# ---------------------------------------------------------------------------
# Smart composite tools
# ---------------------------------------------------------------------------

def _tool_audit_stack(args: dict) -> str:
    techs = validators.validate_technologies(args.get("technologies", ""))
    results: dict[str, dict] = {}
    for tech in techs:
        try:
            data = api_client.search_vulns({
                "product": tech,
                "has_exploits": True,
                "sort": "epss_desc",
                "per_page": 10,
            })
            results[tech] = data
        except api_client.APIError:
            results[tech] = {"total": 0, "items": []}
    return formatters.format_stack_audit(results)


def _tool_generate_finding(args: dict) -> str:
    cve_id = validators.validate_cve_id(args.get("cve_id", ""))
    target = args.get("target")
    notes = args.get("notes")
    if target:
        target = validators.validate_query(target)
    if notes:
        notes = validators.validate_query(notes)
    data = api_client.get_vuln_detail(cve_id)
    return formatters.format_finding(data, target, notes)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _pick_main_file(files: list[dict]) -> str | None:
    """Auto-select the most relevant exploit file."""
    code_exts = {".py", ".rb", ".go", ".c", ".cpp", ".java", ".js", ".pl", ".php", ".sh", ".ps1"}
    code_files = [f for f in files if any(f["path"].endswith(ext) for ext in code_exts)]

    for pattern in ("exploit", "poc", "main", "scan", "vuln", "rce"):
        for f in code_files:
            if pattern in f["path"].lower():
                return f["path"]

    if code_files:
        return max(code_files, key=lambda f: f.get("size", 0))["path"]

    non_readme = [f for f in files if "readme" not in f["path"].lower()]
    if non_readme:
        return max(non_readme, key=lambda f: f.get("size", 0))["path"]

    return files[0]["path"] if files else None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def _run():
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="eip-mcp",
                server_version=__version__,
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )


def main():
    """Entry point for the MCP server."""
    asyncio.run(_run())


if __name__ == "__main__":
    main()
