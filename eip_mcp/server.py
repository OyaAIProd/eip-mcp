"""MCP server for the Exploit Intelligence Platform.

Exposes vulnerability and exploit intelligence to AI assistants via
the Model Context Protocol.  Supports both stdio and Streamable HTTP
transports (MCP spec 2025-03-26).

Usage:
    eip-mcp                                        # stdio (default)
    eip-mcp --transport streamable-http            # HTTP on 127.0.0.1:8080
    eip-mcp --transport streamable-http --port 9000
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
from collections import deque
from threading import Lock
from typing import Any

import mcp.server.stdio
from mcp import types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from eip_mcp import __version__, api_client, formatters, validators
from eip_mcp.validators import ValidationError

logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
logger = logging.getLogger("eip-mcp")

_INSTRUCTIONS = """You have access to the Exploit Intelligence Platform (EIP) — 370K+ vulnerabilities and 105K+ exploits from NVD, CISA KEV, EPSS, ExploitDB, Metasploit, GitHub, and nomi-sec.

TOOL SELECTION GUIDE:
- "What vulns affect OpenSSH?" or any vendor/product query → search_vulnerabilities (has full-text query= param)
- Specific CVE ID mentioned → get_vulnerability (full brief with ranked exploits, AI analysis, MITRE ATT&CK)
- "Find all Metasploit modules" or filter exploits by source/language/author → search_exploits (structured filters ONLY — no free-text query)
- "Find reliable RCE exploits" → search_exploits with attack_type, complexity, reliability filters
- "Exploits for CVE-2024-XXXX" → PREFER get_vulnerability (includes exploits). Use search_exploits with cve= only if you need to page through 50+ exploits.
- Trojans or backdoored exploits → search_exploits with llm_classification=trojan
- All exploits from a vendor → search_exploits with vendor= filter
- Exploit authors → list_authors or get_author
- Vulnerability types or CWEs → list_cwes or get_cwe
- Which vendors have the most vulns → list_vendors
- "What products does Microsoft have?" or need exact product names → list_products
- EDB number or GHSA ID → lookup_alt_id to resolve to CVE
- Tech stack risk assessment → audit_stack
- Nuclei templates or Shodan/FOFA/Google dorks → get_nuclei_templates
- Pentest report finding → generate_finding
- Read exploit source code → get_exploit_code
- Full AI analysis for a single exploit (trojan check, MITRE, summary) → get_exploit_analysis

IMPORTANT — search_vulnerabilities vs search_exploits:
- search_vulnerabilities supports free-text query= ("openssh", "log4j", "apache httpd"). START HERE for product research.
- search_exploits has NO query param. It only has structured filters (source, language, cve, vendor, product, attack_type, etc.).
- To find exploits for a product: search_vulnerabilities first → then get_vulnerability on interesting CVEs (exploits are included).

KEY CONCEPTS:
- EPSS: Probability (0-100%) that a CVE will be exploited in the next 30 days. >90% is very high risk.
- CVSS: Severity score (0-10). Critical >= 9.0, High >= 7.0, Medium >= 4.0.
- KEV: CISA Known Exploited Vulnerabilities — confirmed actively exploited in the wild.
- Exploit ranking: Metasploit modules > verified ExploitDB > GitHub by stars. Trojans flagged at bottom.
- AI Analysis: 61K+ exploits analyzed. Results include attack_type (RCE, SQLi, XSS, DoS, LPE, auth_bypass, info_leak), complexity (trivial/simple/moderate/complex), reliability (reliable/unreliable/untested/theoretical), target_software, MITRE ATT&CK techniques, and deception_indicators for trojans.
MULTI-TOOL WORKFLOWS:
- "Tell me about CVE-XXXX": get_vulnerability → full brief including exploits with MITRE techniques
- "What vulns affect Apache?": search_vulnerabilities(query="apache httpd", has_exploits=true) → get_vulnerability on top hits
- "What should I worry about?": audit_stack with technologies → get_vulnerability on top findings
- "Is there a Metasploit module for X?": get_vulnerability → check METASPLOIT MODULES section
- "Write a finding for my report": generate_finding with CVE, target, and notes
"""

server = Server("eip-mcp", version=__version__, instructions=_INSTRUCTIONS)


# ---------------------------------------------------------------------------
# Local safety controls
# ---------------------------------------------------------------------------


class LocalRateLimitError(Exception):
    """Raised when local (process-level) rate limiting is exceeded."""

    def __init__(self, retry_after_s: float):
        self.retry_after_s = max(0.0, float(retry_after_s))
        super().__init__(f"Rate limited. Retry after {self.retry_after_s:.1f}s")


class RateLimiter:
    """Simple sliding-window limiter for tool calls.

    This limits *tool invocations* (not HTTP requests) per process.
    """

    def __init__(self, max_calls: int, period_s: float):
        self.max_calls = int(max_calls)
        self.period_s = float(period_s)
        self._times: deque[float] = deque()
        # Use a thread lock to avoid binding this limiter to a specific event loop.
        self._lock = Lock()

    def enabled(self) -> bool:
        return self.max_calls > 0 and self.period_s > 0

    def check_or_raise(self, cost: int = 1) -> None:
        if not self.enabled():
            return
        try:
            cost = int(cost)
        except (TypeError, ValueError):
            cost = 1
        if cost <= 0:
            return
        now = time.monotonic()
        with self._lock:
            cutoff = now - self.period_s
            while self._times and self._times[0] < cutoff:
                self._times.popleft()
            # If one call costs more than the whole window budget, fail cleanly.
            if cost > self.max_calls:
                raise LocalRateLimitError(self.period_s)
            if len(self._times) + cost > self.max_calls:
                retry_after = ((self._times[0] + self.period_s) - now) if self._times else self.period_s
                raise LocalRateLimitError(retry_after)
            for _ in range(cost):
                self._times.append(now)


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _float_env(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _estimate_audit_stack_cost(args: dict[str, Any]) -> int:
    """Estimate local rate-limit cost for audit_stack by requested tech count.

    audit_stack does up to 2 backend API calls per technology (product + fallback query).
    """
    raw = args.get("technologies")
    if not isinstance(raw, str):
        return 10  # conservative fallback
    tech_count = len([t for t in raw.split(",") if t.strip()])
    if tech_count <= 0:
        return 10  # conservative fallback for malformed input
    tech_count = min(tech_count, validators.MAX_TECHNOLOGIES)
    return min(10, tech_count * 2)


def _tool_cost(name: str, args: dict[str, Any]) -> int:
    if name == "audit_stack":
        return _estimate_audit_stack_cost(args)
    return 1


_MAX_CONCURRENCY = max(0, _int_env("EIP_MCP_MAX_CONCURRENCY", 4))
_CONCURRENCY_SEM: asyncio.Semaphore | None = None

_MAX_CALLS = max(0, _int_env("EIP_MCP_MAX_CALLS", 60))
_CALL_PERIOD_S = max(0.0, _float_env("EIP_MCP_CALL_PERIOD_SECONDS", 60.0))
_RATE_LIMITER = RateLimiter(_MAX_CALLS, _CALL_PERIOD_S)

# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------


# All EIP tools are read-only lookups against an external HTTP API.
# Calling the same tool twice with the same args yields equivalent results
# (modulo upstream data refreshes), and none of them mutate remote state.
def _ro_annotations(title: str) -> types.ToolAnnotations:
    return types.ToolAnnotations(
        title=title,
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )


# Reusable schema fragments — keep validator constants and JSON Schema in sync.
_CVE_OR_EIP_PATTERN = r"^(?:CVE|EIP)-\d{4}-\d{4,7}$"
_CVE_ID_PATTERN = r"^CVE-\d{4}-\d{4,7}$"
_DATE_PATTERN = r"^\d{4}-\d{2}-\d{2}$"
_CWE_PATTERN = r"^(?:CWE-)?\d{1,9}$"

_PAGE_SCHEMA = {"type": "integer", "minimum": 1, "default": 1, "description": "Page number (default: 1)"}


def _per_page_schema(*, maximum: int, default: int) -> dict[str, Any]:
    return {
        "type": "integer",
        "minimum": 1,
        "maximum": maximum,
        "default": default,
        "description": f"Results per page (1-{maximum}, default: {default})",
    }


TOOLS = [
    types.Tool(
        name="search_vulnerabilities",
        annotations=_ro_annotations("Search Vulnerabilities"),
        description=(
            "Search the Exploit Intelligence Platform for vulnerabilities (CVEs). "
            "Returns a list of matching CVEs with CVSS scores, EPSS exploitation "
            "probability, exploit counts, CISA KEV status, VulnCheck KEV, "
            "InTheWild.io exploitation signals, and ransomware attribution. "
            "Supports full-text search, severity/vendor/product/ecosystem/CWE filters, "
            "CVSS/EPSS thresholds, plus any_exploited and ransomware filters. "
            "When sort is omitted, the API may automatically prefer newest "
            "exploitation, exploit, or nuclei-template activity based on the filters "
            "you set. "
            "Examples: query='apache httpd' with has_exploits=true; "
            "vendor='fortinet' with severity='critical' and is_kev=true sorted by epss_desc; "
            "any_exploited=true with ransomware=true for ransomware-linked CVEs; "
            "cwe='89' with min_cvss=9 for critical SQL injection CVEs."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "maxLength": 200,
                    "description": "Search keywords (e.g. 'apache httpd', 'log4j'). Optional if filters are provided.",
                },
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low"],
                    "description": "Filter by severity level",
                },
                "has_exploits": {
                    "type": "boolean",
                    "description": "Only return CVEs with public exploit code",
                },
                "is_kev": {
                    "type": "boolean",
                    "description": "Only return CISA Known Exploited Vulnerabilities",
                },
                "any_exploited": {
                    "type": "boolean",
                    "description": "Only return CVEs exploited in the wild (CISA KEV + VulnCheck KEV + InTheWild.io)",
                },
                "ransomware": {
                    "type": "boolean",
                    "description": "Only return CVEs with confirmed ransomware campaign use",
                },
                "has_nuclei": {
                    "type": "boolean",
                    "description": "Only return CVEs with Nuclei scanner templates",
                },
                "vendor": {
                    "type": "string",
                    "maxLength": 100,
                    "description": "Filter by vendor name (e.g. 'microsoft', 'fortinet')",
                },
                "product": {
                    "type": "string",
                    "maxLength": 100,
                    "description": "Filter by product name (e.g. 'exchange', 'pan-os')",
                },
                "ecosystem": {
                    "type": "string",
                    "enum": ["npm", "pip", "maven", "go", "crates", "nuget", "rubygems", "composer"],
                    "description": "Filter by package ecosystem",
                },
                "cwe": {
                    "type": "string",
                    "pattern": _CWE_PATTERN,
                    "maxLength": 12,
                    "description": "Filter by CWE ID (e.g. '79' or 'CWE-79')",
                },
                "min_cvss": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 10,
                    "description": "Minimum CVSS v3 score (0-10)",
                },
                "min_score": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 10,
                    "description": "Minimum score for the selected score_version (0-10)",
                },
                "score_version": {
                    "type": "string",
                    "enum": ["v3", "v4", "effective"],
                    "description": "Score family for min_score / score_desc",
                },
                "min_epss": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1,
                    "description": "Minimum EPSS score (0-1)",
                },
                "year": {
                    "type": "integer",
                    "minimum": 1999,
                    "maximum": 2030,
                    "description": "Filter by CVE year (e.g. 2024)",
                },
                "date_from": {
                    "type": "string",
                    "pattern": _DATE_PATTERN,
                    "description": "Start date for CVE publication (YYYY-MM-DD)",
                },
                "date_to": {
                    "type": "string",
                    "pattern": _DATE_PATTERN,
                    "description": "End date for CVE publication (YYYY-MM-DD)",
                },
                "sort": {
                    "type": "string",
                    "enum": [
                        "newest",
                        "published_newest",
                        "oldest",
                        "published_oldest",
                        "cvss_desc",
                        "score_desc",
                        "epss_desc",
                        "relevance",
                        "signal_newest",
                        "exploit_newest",
                        "nuclei_newest",
                    ],
                    "description": "Sort order. Aliases are normalized to the current server schema.",
                },
                "page": _PAGE_SCHEMA,
                "per_page": _per_page_schema(maximum=25, default=10),
            },
        },
    ),
    types.Tool(
        name="get_vulnerability",
        annotations=_ro_annotations("Get Vulnerability Detail"),
        description=(
            "Get a full intelligence brief for a specific vulnerability. Accepts both "
            "CVE-IDs (e.g. CVE-2024-3400) and EIP-IDs (e.g. EIP-2026-12345 for pre-CVE entries). "
            "Returns detailed information including CVSS score and vector, EPSS exploitation "
            "probability, CISA KEV status, description, affected products, ranked exploits "
            "(grouped by Metasploit modules, verified ExploitDB, GitHub PoCs, and trojans), "
            "Nuclei scanner templates with recon dorks, alternate identifiers, and references. "
            "Exploits are ranked by quality: Metasploit modules first (peer-reviewed), "
            "then verified ExploitDB, then GitHub by stars. Trojans are flagged at the bottom."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "pattern": _CVE_OR_EIP_PATTERN,
                    "maxLength": 20,
                    "description": "CVE or EIP identifier (e.g. 'CVE-2024-3400' or 'EIP-2026-12345')",
                },
            },
            "required": ["cve_id"],
        },
    ),
    types.Tool(
        name="get_exploit_code",
        annotations=_ro_annotations("Get Exploit Source Code"),
        description=(
            "Retrieve the source code of a specific exploit by its platform ID. "
            "IMPORTANT: Use the platform's internal ID shown as [id=XXXXX] in results, "
            "NOT the ExploitDB number (EDB-XXXXX). These are different numbering systems. "
            "Returns code from the exploit archive. If no file_path is specified, "
            "auto-selects the most relevant code file. Use this to analyze exploit "
            "mechanics, understand attack techniques, or review PoC code."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "exploit_id": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2**31,
                    "description": "Platform exploit ID (the [id=XXXXX] number from results — NOT the EDB number)",
                },
                "file_path": {
                    "type": "string",
                    "description": "Relative path inside the exploit archive (optional — auto-selects if omitted). Absolute paths and traversal patterns are rejected.",
                    "pattern": r"^(?![\\/])(?![A-Za-z]:[\\/])(?!.*\.\.)(?!.*~).{1,500}$",
                    "maxLength": 500,
                },
            },
            "required": ["exploit_id"],
        },
    ),
    types.Tool(
        name="get_exploit_analysis",
        annotations=_ro_annotations("Get Exploit AI Analysis"),
        description=(
            "Get the full AI analysis for a single exploit by its platform ID. "
            "Returns classification (working_poc, trojan, suspicious, scanner, stub, writeup), "
            "attack type, complexity, reliability, confidence score, authentication requirements, "
            "target software, a summary of what the exploit does, prerequisites, "
            "MITRE ATT&CK techniques, deception indicators for trojans, and the "
            "standalone backdoor-review verdict with operator-risk notes when available. "
            "Use this to check if an exploit is safe before reviewing its code. "
            "Example: exploit_id=61514 returns a TROJAN warning with deception indicators."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "exploit_id": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2**31,
                    "description": "Platform exploit ID (the [id=XXXXX] number from results — NOT the EDB number)",
                },
            },
            "required": ["exploit_id"],
        },
    ),
    types.Tool(
        name="get_nuclei_templates",
        annotations=_ro_annotations("Get Nuclei Templates"),
        description=(
            "Get Nuclei scanner templates and recon dorks for a vulnerability. Returns "
            "template metadata, severity, verification status, tags, and ready-to-use "
            "Shodan, FOFA, and Google dork queries for target identification. Accepts "
            "both CVE-IDs and EIP-IDs. Use this to plan scanning or reconnaissance."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "pattern": _CVE_OR_EIP_PATTERN,
                    "maxLength": 20,
                    "description": "CVE or EIP identifier (e.g. 'CVE-2024-27198')",
                },
            },
            "required": ["cve_id"],
        },
    ),
    types.Tool(
        name="get_platform_stats",
        annotations=_ro_annotations("Get Platform Statistics"),
        description=(
            "Get platform-wide statistics from the Exploit Intelligence Platform. "
            "Returns total counts of vulnerabilities, exploits, KEV entries, Nuclei "
            "templates, vendors, and authors, plus the last data update timestamp."
        ),
        inputSchema={"type": "object", "properties": {}},
    ),
    types.Tool(
        name="check_health",
        annotations=_ro_annotations("Check API Health"),
        description=(
            "Check the EIP API health and data freshness. Returns database status "
            "and timestamps for each of the 10 ingestion sources (NVD, KEV, EPSS, "
            "ExploitDB, GitHub, Metasploit, etc.)."
        ),
        inputSchema={"type": "object", "properties": {}},
    ),
    types.Tool(
        name="search_exploits",
        annotations=_ro_annotations("Search Exploits"),
        description=(
            "Browse and filter exploits using STRUCTURED FILTERS ONLY (no free-text query). "
            "Use this to filter by source (github, metasploit, exploitdb, nomisec, gitlab, inthewild, vulncheck_xdb, patchapalooza), language "
            "(python, ruby, etc.), LLM classification (working_poc, trojan, suspicious, scanner, "
            "stub, writeup, tool, no_code), author, min stars, code availability, CVE ID, vendor, or product. "
            "Also filter by AI analysis: attack_type (RCE, SQLi, XSS, DoS, LPE, auth_bypass, "
            "info_leak), complexity (trivial/simple/moderate/complex), reliability "
            "(reliable/unreliable/untested/theoretical), requires_auth. "
            "NOTE: To search by product name (e.g. 'OpenSSH', 'Apache'), use "
            "search_vulnerabilities instead — it has free-text query and get_vulnerability "
            "already includes exploits in the response. "
            "Examples: source='metasploit' for all Metasploit modules; "
            "attack_type='RCE' with reliability='reliable' for weaponizable RCE exploits; "
            "cve='CVE-2024-3400' for all exploits targeting a specific CVE; "
            "vendor='mitel' for all Mitel exploits."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "source": {
                    "type": "string",
                    "enum": sorted(validators._SOURCES),
                    "description": "Filter by source",
                },
                "language": {
                    "type": "string",
                    "maxLength": 40,
                    "description": "Filter by language: python, ruby, go, c, etc.",
                },
                "llm_classification": {
                    "type": "string",
                    "enum": sorted(validators._LLM_CLASSIFICATIONS),
                    "description": "Filter by LLM classification",
                },
                "attack_type": {
                    "type": "string",
                    "enum": [
                        "RCE",
                        "SQLi",
                        "XSS",
                        "DoS",
                        "LPE",
                        "auth_bypass",
                        "info_leak",
                        "deserialization",
                        "other",
                    ],
                    "description": "Filter by attack type from AI analysis (case-insensitive on input; canonical casing returned)",
                },
                "complexity": {
                    "type": "string",
                    "enum": sorted(validators._COMPLEXITIES),
                    "description": "Filter by exploit complexity",
                },
                "reliability": {
                    "type": "string",
                    "enum": sorted(validators._RELIABILITIES),
                    "description": "Filter by exploit reliability",
                },
                "requires_auth": {
                    "type": "boolean",
                    "description": "Filter by whether exploit requires authentication",
                },
                "author": {"type": "string", "maxLength": 200, "description": "Filter by author name"},
                "min_stars": {"type": "integer", "minimum": 0, "description": "Minimum GitHub stars"},
                "has_code": {"type": "boolean", "description": "Only exploits with downloadable code"},
                "cve": {
                    "type": "string",
                    "pattern": _CVE_ID_PATTERN,
                    "maxLength": 20,
                    "description": "Filter by CVE ID (e.g. 'CVE-2024-3400') — returns all exploits for that CVE",
                },
                "vendor": {
                    "type": "string",
                    "maxLength": 100,
                    "description": "Filter by vendor name (e.g. 'mitel', 'fortinet') — returns exploits for all CVEs affecting that vendor",
                },
                "product": {
                    "type": "string",
                    "maxLength": 100,
                    "description": "Filter by product name (e.g. 'micollab', 'pan-os')",
                },
                "sort": {"type": "string", "enum": ["newest", "stars_desc"], "description": "Sort order"},
                "page": _PAGE_SCHEMA,
                "per_page": _per_page_schema(maximum=25, default=10),
            },
        },
    ),
    types.Tool(
        name="list_authors",
        annotations=_ro_annotations("List Exploit Authors"),
        description=(
            "List exploit authors/researchers ranked by exploit count. Returns the top "
            "security researchers with their exploit counts and handles. "
            "Use this when asked 'who are the top exploit authors?' or 'who writes the most exploits?'"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "page": _PAGE_SCHEMA,
                "per_page": _per_page_schema(maximum=50, default=25),
            },
        },
    ),
    types.Tool(
        name="get_author",
        annotations=_ro_annotations("Get Author Profile"),
        description=(
            "Get an exploit author's profile with all their exploits. Returns author name, "
            "handle, total exploit count, activity start date, and a paginated list of their "
            "exploits with CVE context. Use this when asked about a specific researcher "
            "like 'show me all exploits by Chocapikk'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "author_name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": "Author name (e.g. 'Chocapikk')",
                },
            },
            "required": ["author_name"],
        },
    ),
    types.Tool(
        name="list_cwes",
        annotations=_ro_annotations("List CWE Categories"),
        description=(
            "List CWE (Common Weakness Enumeration) categories ranked by vulnerability count. "
            "Returns CWE IDs, names, short labels, exploit likelihood, and how many CVEs "
            "have that weakness. Use this when asked 'what are the most common vulnerability types?'"
        ),
        inputSchema={"type": "object", "properties": {}},
    ),
    types.Tool(
        name="get_cwe",
        annotations=_ro_annotations("Get CWE Detail"),
        description=(
            "Get details for a specific CWE including full name, description, exploit "
            "likelihood, parent CWE, and total vulnerability count. "
            "Example: cwe_id='CWE-79' returns details about Cross-Site Scripting."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cwe_id": {
                    "type": "string",
                    "pattern": _CWE_PATTERN,
                    "maxLength": 12,
                    "description": "CWE identifier (e.g. 'CWE-79' or '79')",
                },
            },
            "required": ["cwe_id"],
        },
    ),
    types.Tool(
        name="list_vendors",
        annotations=_ro_annotations("List Vendors"),
        description=(
            "List software vendors ranked by vulnerability count. Returns the top 200 "
            "vendors with their total CVE counts. Use this when asked 'which vendors have "
            "the most vulnerabilities?' or to understand the threat landscape by vendor."
        ),
        inputSchema={"type": "object", "properties": {}},
    ),
    types.Tool(
        name="list_products",
        annotations=_ro_annotations("List Vendor Products"),
        description=(
            "List products for a specific vendor with vulnerability counts. Use this "
            "to discover exact product names for filtering. Product names in the "
            "database use CPE conventions (e.g. 'exchange_server' not 'exchange', "
            "'windows_10' not 'windows 10'). Example: vendor='microsoft' returns "
            "products like exchange_server, windows_10, office, edge_chromium."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "vendor": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 100,
                    "description": "Vendor name (e.g. 'microsoft', 'apache', 'fortinet')",
                },
            },
            "required": ["vendor"],
        },
    ),
    types.Tool(
        name="lookup_alt_id",
        annotations=_ro_annotations("Lookup Alternate ID"),
        description=(
            "Look up a vulnerability by an alternate identifier such as an ExploitDB "
            "ID (EDB-XXXXX) or GitHub Security Advisory ID (GHSA-XXXXX). Returns the "
            "matching CVE-ID with basic severity info. Use this when you have an EDB "
            "number or GHSA ID and need to find the corresponding CVE."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "alt_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 100,
                    "description": "Alternate ID (e.g. 'EDB-48537', 'GHSA-jfh8-c2jp-5v3q')",
                },
            },
            "required": ["alt_id"],
        },
    ),
    types.Tool(
        name="audit_stack",
        annotations=_ro_annotations("Audit Tech Stack"),
        description=(
            "Audit a technology stack for exploitable vulnerabilities. Accepts a "
            "comma-separated list of technologies (max 5) and searches for critical/ "
            "high severity CVEs with public exploits for each one, sorted by EPSS "
            "exploitation probability. Use this when a user describes their "
            "infrastructure and wants to know what to patch first. "
            "Example: technologies='nginx, postgresql, node.js' returns a risk-sorted "
            "list of exploitable CVEs grouped by technology. "
            "Rate-limit cost: each technology requires up to 2 API calls; "
            "5 technologies counts as up to 10 calls toward your rate limit."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "technologies": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 300,
                    "description": "Comma-separated list of technologies (e.g. 'nginx, postgresql, node.js'). Max 5.",
                },
            },
            "required": ["technologies"],
        },
    ),
    types.Tool(
        name="generate_finding",
        annotations=_ro_annotations("Generate Pentest Finding"),
        description=(
            "Generate a pentest report finding in Markdown format for a specific "
            "vulnerability. Fetches full detail and formats it as a professional finding "
            "with severity, CVSS, description, affected products, exploit availability, "
            "and references. Accepts both CVE-IDs and EIP-IDs. Optionally include the "
            "target system tested and tester notes. The output is ready to paste into "
            "a pentest report. "
            "Example: cve_id='CVE-2024-3400', target='fw.corp.example.com', "
            "notes='Confirmed RCE via GlobalProtect gateway'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "pattern": _CVE_OR_EIP_PATTERN,
                    "maxLength": 20,
                    "description": "CVE or EIP identifier (e.g. 'CVE-2024-3400')",
                },
                "target": {
                    "type": "string",
                    "maxLength": 200,
                    "description": "Target system tested (e.g. 'fw.corp.example.com'). Optional.",
                },
                "notes": {
                    "type": "string",
                    "maxLength": 200,
                    "description": "Tester notes to include in the finding. Optional.",
                },
            },
            "required": ["cve_id"],
        },
    ),
]


@server.list_tools()  # type: ignore[no-untyped-call]  # mcp SDK decorator is untyped
async def handle_list_tools() -> list[types.Tool]:
    return TOOLS


# ---------------------------------------------------------------------------
# Prompt definitions (MCP Prompts / "Skills")
# ---------------------------------------------------------------------------

PROMPTS = [
    types.Prompt(
        name="investigate-cve",
        description="Deep-dive investigation of a specific CVE — vulnerability details, exploit analysis, code review, and Nuclei templates",
        arguments=[
            types.PromptArgument(
                name="cve_id",
                description="CVE or EIP identifier (e.g. 'CVE-2024-3400')",
                required=True,
            ),
        ],
    ),
    types.Prompt(
        name="audit-stack",
        description="Audit a technology stack for exploitable vulnerabilities, sorted by exploitation probability",
        arguments=[
            types.PromptArgument(
                name="technologies",
                description="Comma-separated list of technologies (e.g. 'nginx, postgresql, node.js'). Max 5.",
                required=True,
            ),
        ],
    ),
    types.Prompt(
        name="pentest-finding",
        description="Generate a professional pentest report finding for a specific vulnerability",
        arguments=[
            types.PromptArgument(
                name="cve_id",
                description="CVE or EIP identifier (e.g. 'CVE-2024-3400')",
                required=True,
            ),
            types.PromptArgument(
                name="target",
                description="Target system tested (e.g. 'fw.corp.example.com')",
                required=False,
            ),
            types.PromptArgument(
                name="notes",
                description="Tester notes to include in the finding",
                required=False,
            ),
        ],
    ),
    types.Prompt(
        name="threat-landscape",
        description="Analyze the threat landscape for a specific vendor or product — KEV, ransomware, and actively exploited vulnerabilities",
        arguments=[
            types.PromptArgument(
                name="vendor",
                description="Vendor name (e.g. 'fortinet', 'microsoft')",
                required=True,
            ),
            types.PromptArgument(
                name="product",
                description="Product name to narrow the analysis (e.g. 'exchange_server')",
                required=False,
            ),
        ],
    ),
    types.Prompt(
        name="exploit-analysis",
        description="Safety-first analysis of a specific exploit — AI classification, trojan check, code review, and MITRE ATT&CK mapping",
        arguments=[
            types.PromptArgument(
                name="exploit_id",
                description="Platform exploit ID (the [id=XXXXX] number from results)",
                required=True,
            ),
        ],
    ),
    types.Prompt(
        name="trending-threats",
        description="Briefing on trending threats — recently published vulnerabilities with active exploitation or high EPSS scores",
        arguments=[
            types.PromptArgument(
                name="days",
                description="Look-back window in days (default: 7)",
                required=False,
            ),
            types.PromptArgument(
                name="focus",
                description="Focus area: 'kev' for CISA KEV, 'ransomware' for ransomware-linked, 'exploited' for any in-the-wild exploitation (default: exploited)",
                required=False,
            ),
        ],
    ),
]


@server.list_prompts()  # type: ignore[no-untyped-call]  # mcp SDK decorator is untyped
async def handle_list_prompts() -> list[types.Prompt]:
    return PROMPTS


@server.get_prompt()  # type: ignore[no-untyped-call]  # mcp SDK decorator is untyped
async def handle_get_prompt(name: str, arguments: dict[str, str] | None) -> types.GetPromptResult:
    args = arguments or {}
    builders = {
        "investigate-cve": _prompt_investigate_cve,
        "audit-stack": _prompt_audit_stack,
        "pentest-finding": _prompt_pentest_finding,
        "threat-landscape": _prompt_threat_landscape,
        "exploit-analysis": _prompt_exploit_analysis,
        "trending-threats": _prompt_trending_threats,
    }
    builder = builders.get(name)
    if not builder:
        raise ValueError(f"Unknown prompt: {name}")
    return builder(args)


def _prompt_investigate_cve(args: dict[str, str]) -> types.GetPromptResult:
    cve_id = args.get("cve_id", "CVE-XXXX-XXXXX")
    return types.GetPromptResult(
        description=f"Investigate {cve_id}",
        messages=[
            types.PromptMessage(
                role="user",
                content=types.TextContent(
                    type="text",
                    text=(
                        f"Conduct a deep-dive investigation of {cve_id}.\n\n"
                        "Follow this workflow:\n"
                        f"1. Call get_vulnerability for {cve_id} to get the full intelligence brief "
                        "(severity, CVSS, EPSS, description, affected products, and ranked exploits).\n"
                        "2. For each exploit listed, call get_exploit_analysis to check its AI classification "
                        "(working_poc, trojan, suspicious), attack type, complexity, reliability, and MITRE ATT&CK techniques. "
                        "Flag any trojans or suspicious exploits.\n"
                        "3. For the highest-ranked non-trojan exploit, call get_exploit_code to retrieve "
                        "and review the source code. Summarize what it does.\n"
                        f"4. Call get_nuclei_templates for {cve_id} to find scanner templates and recon dorks.\n\n"
                        "Present a structured report with:\n"
                        "- Executive summary (severity, exploitability, real-world risk)\n"
                        "- Technical details (attack vector, prerequisites, affected versions)\n"
                        "- Exploit landscape (available exploits ranked by quality, trojan warnings)\n"
                        "- Detection & scanning (Nuclei templates, Shodan/FOFA dorks)\n"
                        "- Remediation guidance"
                    ),
                ),
            ),
        ],
    )


def _prompt_audit_stack(args: dict[str, str]) -> types.GetPromptResult:
    technologies = args.get("technologies", "")
    return types.GetPromptResult(
        description=f"Audit technology stack: {technologies}",
        messages=[
            types.PromptMessage(
                role="user",
                content=types.TextContent(
                    type="text",
                    text=(
                        f"Audit the following technology stack for exploitable vulnerabilities: {technologies}\n\n"
                        "Follow this workflow:\n"
                        f'1. Call audit_stack with technologies="{technologies}" to get a risk-sorted '
                        "overview of critical/high severity CVEs with public exploits.\n"
                        "2. For the top 3-5 highest-risk findings (by EPSS score), call get_vulnerability "
                        "to get full details including exploit availability and MITRE ATT&CK techniques.\n\n"
                        "Present a prioritized report with:\n"
                        "- Executive summary (total findings, critical count, immediate actions needed)\n"
                        "- Priority 1 — patch immediately (actively exploited, high EPSS, CISA KEV)\n"
                        "- Priority 2 — patch soon (exploit available, high CVSS but lower EPSS)\n"
                        "- Priority 3 — monitor (high severity but no public exploit yet)\n"
                        "- For each finding: CVE ID, CVSS, EPSS, exploit availability, and remediation"
                    ),
                ),
            ),
        ],
    )


def _prompt_pentest_finding(args: dict[str, str]) -> types.GetPromptResult:
    cve_id = args.get("cve_id", "CVE-XXXX-XXXXX")
    target = args.get("target", "")
    notes = args.get("notes", "")
    target_clause = f', target="{target}"' if target else ""
    notes_clause = f', notes="{notes}"' if notes else ""
    return types.GetPromptResult(
        description=f"Generate pentest finding for {cve_id}",
        messages=[
            types.PromptMessage(
                role="user",
                content=types.TextContent(
                    type="text",
                    text=(
                        f"Generate a professional pentest report finding for {cve_id}.\n\n"
                        "Follow this workflow:\n"
                        f'1. Call generate_finding with cve_id="{cve_id}"{target_clause}{notes_clause} '
                        "to get the formatted finding.\n"
                        "2. Review the output and enhance it with:\n"
                        "   - Clear risk rating and business impact statement\n"
                        "   - Specific remediation steps (not just 'apply patch')\n"
                        "   - Evidence section describing how the vulnerability was confirmed\n"
                        "   - References to vendor advisories and patches\n\n"
                        "Output the final finding in Markdown format, ready to paste into a pentest report."
                    ),
                ),
            ),
        ],
    )


def _prompt_threat_landscape(args: dict[str, str]) -> types.GetPromptResult:
    vendor = args.get("vendor", "")
    product = args.get("product", "")
    product_clause = f" (product: {product})" if product else ""
    product_filter = f', product="{product}"' if product else ""
    return types.GetPromptResult(
        description=f"Threat landscape for {vendor}{product_clause}",
        messages=[
            types.PromptMessage(
                role="user",
                content=types.TextContent(
                    type="text",
                    text=(
                        f"Analyze the threat landscape for vendor: {vendor}{product_clause}.\n\n"
                        "Follow this workflow:\n"
                        f'1. Call list_products with vendor="{vendor}" to discover all products and their '
                        "vulnerability counts.\n"
                        f'2. Call search_vulnerabilities with vendor="{vendor}"{product_filter}, '
                        'is_kev=true, sort="newest" to find CISA KEV entries.\n'
                        f'3. Call search_vulnerabilities with vendor="{vendor}"{product_filter}, '
                        'any_exploited=true, sort="epss_desc" to find actively exploited CVEs.\n'
                        f'4. Call search_vulnerabilities with vendor="{vendor}"{product_filter}, '
                        "ransomware=true to find ransomware-linked CVEs.\n\n"
                        "Present a structured threat landscape report with:\n"
                        "- Overview (total products, total CVEs, KEV count)\n"
                        "- Actively exploited vulnerabilities (sorted by EPSS)\n"
                        "- Ransomware-linked vulnerabilities\n"
                        "- CISA KEV entries requiring urgent patching\n"
                        "- Trend analysis (are things getting better or worse?)"
                    ),
                ),
            ),
        ],
    )


def _prompt_exploit_analysis(args: dict[str, str]) -> types.GetPromptResult:
    exploit_id = args.get("exploit_id", "0")
    return types.GetPromptResult(
        description=f"Analyze exploit {exploit_id}",
        messages=[
            types.PromptMessage(
                role="user",
                content=types.TextContent(
                    type="text",
                    text=(
                        f"Perform a safety-first analysis of exploit {exploit_id}.\n\n"
                        "Follow this workflow:\n"
                        f"1. FIRST call get_exploit_analysis for exploit_id={exploit_id} to check "
                        "the AI classification. If it is classified as 'trojan' or 'suspicious', "
                        "WARN prominently and list all deception indicators. Do NOT proceed to code "
                        "review for trojans.\n"
                        f"2. If the exploit is classified as safe (working_poc, scanner, tool), "
                        f"call get_exploit_code for exploit_id={exploit_id} to retrieve the source code.\n"
                        "3. Review the code and identify:\n"
                        "   - Attack type and technique\n"
                        "   - Prerequisites (authentication, network access, specific versions)\n"
                        "   - Reliability assessment\n"
                        "   - MITRE ATT&CK techniques used\n\n"
                        "Present a structured analysis with:\n"
                        "- Safety verdict (safe / suspicious / trojan) with confidence score\n"
                        "- Technical summary of what the exploit does\n"
                        "- Attack prerequisites and complexity\n"
                        "- MITRE ATT&CK mapping\n"
                        "- Code review highlights (key functions, payloads, indicators)"
                    ),
                ),
            ),
        ],
    )


def _prompt_trending_threats(args: dict[str, str]) -> types.GetPromptResult:
    days = args.get("days", "7")
    focus = args.get("focus", "exploited")

    # Build the date filter description
    try:
        days_int = int(days)
    except (ValueError, TypeError):
        days_int = 7

    # Map focus to search parameters
    focus_map = {
        "kev": ("is_kev=true", "CISA Known Exploited Vulnerabilities"),
        "ransomware": ("ransomware=true", "ransomware-linked vulnerabilities"),
        "exploited": ("any_exploited=true", "vulnerabilities exploited in the wild"),
    }
    filter_param, focus_desc = focus_map.get(focus, focus_map["exploited"])

    return types.GetPromptResult(
        description=f"Trending threats — last {days_int} days ({focus})",
        messages=[
            types.PromptMessage(
                role="user",
                content=types.TextContent(
                    type="text",
                    text=(
                        f"Generate a trending threats briefing for the last {days_int} days, "
                        f"focused on {focus_desc}.\n\n"
                        "Follow this workflow:\n"
                        f'1. Call search_vulnerabilities with {filter_param}, sort="newest", '
                        f"per_page=10 to find recent {focus_desc}.\n"
                        '2. Call search_vulnerabilities with has_exploits=true, sort="epss_desc", '
                        "per_page=10, min_epss=0.5 to find CVEs most likely to be exploited soon.\n"
                        "3. For the top 3 most critical findings, call get_vulnerability to get full "
                        "details and exploit landscape.\n\n"
                        "Present a threat intelligence briefing with:\n"
                        "- Executive summary (key takeaways for security leadership)\n"
                        "- Critical alerts (actively exploited, requires immediate action)\n"
                        "- Emerging threats (high EPSS, exploit available, not yet widely exploited)\n"
                        "- Recommendations (what to patch first, what to monitor)\n"
                        "- Statistics (total new CVEs, exploit counts, KEV additions)"
                    ),
                ),
            ),
        ],
    )


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict[str, Any] | None) -> Any:
    """Route tool calls to handlers with validation and error handling.

    Notes:
    - Tool calls run with local concurrency and rate limiting.
    - Sync work (HTTP calls) executes in a worker thread to avoid blocking the event loop.
    """
    args = arguments or {}

    try:
        _RATE_LIMITER.check_or_raise(cost=_tool_cost(name, args))

        global _CONCURRENCY_SEM
        if _MAX_CONCURRENCY and _CONCURRENCY_SEM is None:
            _CONCURRENCY_SEM = asyncio.Semaphore(_MAX_CONCURRENCY)

        if _CONCURRENCY_SEM is None:
            result = await asyncio.to_thread(_dispatch, name, args)
        else:
            async with _CONCURRENCY_SEM:
                result = await asyncio.to_thread(_dispatch, name, args)

        return _tool_result(result, is_error=False)

    except LocalRateLimitError as exc:
        return _tool_result(
            f"Rate limited locally to protect reliability. Retry after {exc.retry_after_s:.1f}s.",
            is_error=True,
        )
    except ValidationError as exc:
        return _tool_result(f"Validation error: {exc}", is_error=True)
    except api_client.APIError as exc:
        if exc.status_code == 404:
            if "cwe_id" in args:
                cwe_val = args["cwe_id"]
                cwe_display = cwe_val if str(cwe_val).upper().startswith("CWE-") else f"CWE-{cwe_val}"
                return _tool_result(f"{cwe_display} not found in database.", is_error=True)
            if "author_name" in args:
                return _tool_result(f"Author '{args['author_name']}' not found.", is_error=True)
            if "alt_id" in args:
                return _tool_result(f"No CVE found for '{args['alt_id']}'.", is_error=True)
            ident = args.get("cve_id", args.get("exploit_id", "?"))
            return _tool_result(f"Not found: {ident}", is_error=True)
        if exc.status_code == 429:
            return _tool_result(f"Rate limited by the EIP API. {exc.message}", is_error=True)
        if exc.status_code == 0:
            return _tool_result(f"Network error contacting the EIP API. {exc.message}", is_error=True)
        return _tool_result(f"API error: {exc.message}", is_error=True)
    except Exception:
        logger.exception("Unexpected error in tool %s", name)
        return _tool_result("Internal error processing request. Please try again.", is_error=True)


def _tool_result(text: str, *, is_error: bool) -> Any:
    """Build a CallTool result with explicit error signaling when supported."""
    content: list[Any] = [types.TextContent(type="text", text=text)]

    # Newer MCP SDKs expose CallToolResult (with an isError field) which clients
    # use to distinguish normal output from failures.
    if hasattr(types, "CallToolResult"):
        try:
            return types.CallToolResult(content=content, isError=is_error)
        except TypeError:
            # Some SDK versions may use snake_case; keep compatibility.
            return types.CallToolResult(content=content, is_error=is_error)  # type: ignore[call-arg]

    # Fallback for older SDKs.
    return content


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
    elif name == "get_exploit_analysis":
        return _tool_get_exploit_analysis(args)
    elif name == "get_nuclei_templates":
        return _tool_get_nuclei(args)
    elif name == "get_platform_stats":
        return _tool_stats()
    elif name == "check_health":
        return _tool_health()
    elif name == "search_exploits":
        return _tool_search_exploits(args)
    elif name == "list_authors":
        return _tool_list_authors(args)
    elif name == "get_author":
        return _tool_get_author(args)
    elif name == "list_cwes":
        return _tool_list_cwes()
    elif name == "get_cwe":
        return _tool_get_cwe(args)
    elif name == "list_vendors":
        return _tool_list_vendors()
    elif name == "list_products":
        return _tool_list_products(args)
    elif name == "lookup_alt_id":
        return _tool_lookup_alt_id(args)
    elif name == "audit_stack":
        return _tool_audit_stack(args)
    elif name == "generate_finding":
        return _tool_generate_finding(args)
    else:
        raise ValidationError(f"Unknown tool: {name}")


# ---------------------------------------------------------------------------
# Core tool handlers
# ---------------------------------------------------------------------------


def _copy_bool_arg(args: dict[str, Any], params: dict[str, Any], key: str) -> None:
    """Copy tri-state boolean args (`True`/`False`/omitted) into API params."""
    if key not in args:
        return
    value = args[key]
    if value is None:
        return
    if not isinstance(value, bool):
        raise ValidationError(f"{key} must be a boolean")
    params[key] = value


def _tool_search(args: dict[str, Any]) -> str:
    params: dict[str, Any] = {}
    if args.get("query"):
        params["q"] = validators.validate_query(args["query"])
    if args.get("severity"):
        params["severity"] = validators.validate_severity(args["severity"])
    _copy_bool_arg(args, params, "has_exploits")
    _copy_bool_arg(args, params, "is_kev")
    _copy_bool_arg(args, params, "any_exploited")
    _copy_bool_arg(args, params, "ransomware")
    _copy_bool_arg(args, params, "has_nuclei")
    if args.get("vendor"):
        params["vendor"] = validators.validate_vendor(args["vendor"])
    if args.get("product"):
        params["product"] = validators.validate_product(args["product"])
    if args.get("ecosystem"):
        params["ecosystem"] = validators.validate_ecosystem(args["ecosystem"])
    if args.get("cwe"):
        params["cwe"] = validators.validate_cwe(args["cwe"])
    if "min_cvss" in args and args["min_cvss"] is not None:
        params["min_cvss"] = validators.validate_cvss(args["min_cvss"])
    if "min_score" in args and args["min_score"] is not None:
        params["min_score"] = validators.validate_cvss(args["min_score"])
    if args.get("score_version"):
        params["score_version"] = validators.validate_score_version(args["score_version"])
    if "min_epss" in args and args["min_epss"] is not None:
        params["min_epss"] = validators.validate_epss(args["min_epss"])
    if "year" in args and args["year"] is not None:
        params["year"] = validators.validate_year(args["year"])
    if args.get("date_from"):
        params["date_from"] = validators.validate_date(args["date_from"])
    if args.get("date_to"):
        params["date_to"] = validators.validate_date(args["date_to"])
    if args.get("sort"):
        params["sort"] = validators.validate_sort(args["sort"])
    if "page" in args and args["page"] is not None:
        params["page"] = validators.validate_page(args["page"])
    if "per_page" in args and args["per_page"] is not None:
        params["per_page"] = validators.validate_per_page(args["per_page"])
    else:
        params["per_page"] = 10

    if not params or all(k in ("per_page", "page") for k in params):
        raise ValidationError("Provide a search query or at least one filter.")

    data = api_client.search_vulns(params)
    return formatters.format_search_results(data)


def _tool_get_vuln(args: dict[str, Any]) -> str:
    vuln_id = validators.validate_vuln_id(args.get("cve_id", ""))
    data = api_client.get_vuln_detail(vuln_id)
    return formatters.format_vuln_detail(data)


def _tool_get_code(args: dict[str, Any]) -> str:
    exploit_id = validators.validate_exploit_id(args.get("exploit_id", ""))
    file_path = args.get("file_path")

    if file_path:
        file_path = validators.validate_file_path(file_path)
    else:
        # Auto-select: list files and pick the best one
        files = api_client.list_exploit_files(exploit_id)
        if not files:
            try:
                meta = api_client.get_exploit_analysis(exploit_id)
            except api_client.APIError as exc:
                logger.warning("get_exploit_code: analysis fetch failed for %r: %s", exploit_id, exc)
                meta = {}
            source = (meta.get("source") or "").lower()
            source_url = meta.get("source_url")
            if source == "metasploit" and source_url:
                return (
                    f"No local code files are mirrored for exploit {exploit_id} (source: metasploit).\n"
                    f"Use source_url instead: {source_url}"
                )
            if source_url:
                return (
                    f"No local code files found for exploit {exploit_id}.\nUpstream source URL: {source_url}"
                )
            return f"No code files found for exploit {exploit_id}."
        file_path = _pick_main_file(files)
        if not file_path:
            return (
                formatters.format_exploit_files(files, exploit_id)
                + "\n\nSpecify file_path to view a specific file."
            )

    code = api_client.get_exploit_code(exploit_id, file_path)
    return formatters.format_exploit_code(code, file_path)


def _tool_get_exploit_analysis(args: dict[str, Any]) -> str:
    exploit_id = validators.validate_exploit_id(args.get("exploit_id", ""))
    data = api_client.get_exploit_analysis(exploit_id)
    return formatters.format_exploit_analysis(data)


def _tool_get_nuclei(args: dict[str, Any]) -> str:
    cve_id = validators.validate_vuln_id(args.get("cve_id", ""))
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
# Browse tool handlers (new endpoints)
# ---------------------------------------------------------------------------


def _tool_search_exploits(args: dict[str, Any]) -> str:
    params: dict[str, Any] = {}
    if args.get("source"):
        params["source"] = validators.validate_source(args["source"])
    if args.get("language"):
        params["language"] = validators.validate_language(args["language"])
    if args.get("llm_classification"):
        params["llm_classification"] = validators.validate_llm_classification(args["llm_classification"])
    if args.get("attack_type"):
        params["attack_type"] = validators.validate_attack_type(args["attack_type"])
    if args.get("complexity"):
        params["complexity"] = validators.validate_complexity(args["complexity"])
    if args.get("reliability"):
        params["reliability"] = validators.validate_reliability(args["reliability"])
    if "requires_auth" in args and args["requires_auth"] is not None:
        if not isinstance(args["requires_auth"], bool):
            raise ValidationError("requires_auth must be true or false")
        params["requires_auth"] = args["requires_auth"]
    if args.get("author"):
        params["author"] = validators.validate_query(args["author"])
    if args.get("min_stars") is not None:
        params["min_stars"] = validators.validate_min_stars(args["min_stars"])
    if "has_code" in args and args["has_code"] is not None:
        if not isinstance(args["has_code"], bool):
            raise ValidationError("has_code must be true or false")
        params["has_code"] = args["has_code"]
    if args.get("cve"):
        params["cve"] = validators.validate_cve_id(args["cve"])
    if args.get("vendor"):
        params["vendor"] = validators.validate_vendor(args["vendor"])
    if args.get("product"):
        params["product"] = validators.validate_product(args["product"])
    if args.get("sort"):
        s = args["sort"]
        if s not in ("newest", "stars_desc"):
            raise ValidationError("sort must be 'newest' or 'stars_desc'")
        params["sort"] = s
    if "page" in args and args["page"] is not None:
        params["page"] = validators.validate_page(args["page"])
    if args.get("per_page") is not None:
        params["per_page"] = validators.validate_per_page(args["per_page"])
    else:
        params["per_page"] = 10

    if not params or all(k in ("per_page", "page", "sort") for k in params):
        raise ValidationError(
            "Provide at least one filter (source, language, cve, vendor, attack_type, etc.)."
        )

    data = api_client.search_exploits(params)
    return formatters.format_exploit_search(data)


def _tool_list_authors(args: dict[str, Any]) -> str:
    params: dict[str, Any] = {}
    if "page" in args and args["page"] is not None:
        params["page"] = validators.validate_page(args["page"])
    if args.get("per_page") is not None:
        try:
            val = int(args["per_page"])
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"per_page must be an integer, got: '{args['per_page']}'") from exc
        if val < 1 or val > 50:
            raise ValidationError(f"per_page must be 1-50, got: {val}")
        params["per_page"] = val
    else:
        params["per_page"] = 25
    data = api_client.list_authors(params)
    return formatters.format_authors_list(data)


def _tool_get_author(args: dict[str, Any]) -> str:
    name = validators.validate_query(args.get("author_name", ""))
    if not name:
        raise ValidationError("author_name is required")
    data = api_client.get_author(name)
    return formatters.format_author_detail(data)


def _tool_list_cwes() -> str:
    data = api_client.list_cwes()
    return formatters.format_cwe_list(data)


def _tool_get_cwe(args: dict[str, Any]) -> str:
    cwe_id = validators.validate_cwe(args.get("cwe_id", ""))
    data = api_client.get_cwe(f"CWE-{cwe_id}")
    return formatters.format_cwe_detail(data)


def _tool_list_vendors() -> str:
    data = api_client.list_vendors()
    return formatters.format_vendors_list(data)


def _tool_list_products(args: dict[str, Any]) -> str:
    vendor = validators.validate_vendor(args.get("vendor", ""))
    if not vendor:
        raise ValidationError("vendor is required")
    data = api_client.list_vendor_products(vendor)
    return formatters.format_products_list(data)


def _tool_lookup_alt_id(args: dict[str, Any]) -> str:
    alt_id = validators.clean_string(args.get("alt_id", ""), max_len=100)
    if not alt_id:
        raise ValidationError("alt_id is required")
    data = api_client.lookup_alt_id(alt_id)
    cve = data.get("cve_id") or data.get("eip_id", "?")
    title = data.get("title") or "No title"
    sev = (data.get("severity_label") or "?").upper()
    cvss = data.get("cvss_v3_score")
    cvss_ver = "v3"
    if cvss is None:
        cvss = data.get("cvss_v4_score")
        cvss_ver = "v4"
    cvss_str = f"CVSS {cvss_ver}: {cvss:.1f}" if cvss is not None else ""
    return f"{data.get('alt_id', alt_id)} → {cve}\n{title}  [{sev}]  {cvss_str}"


# ---------------------------------------------------------------------------
# Smart composite tools
# ---------------------------------------------------------------------------


def _tool_audit_stack(args: dict[str, Any]) -> str:
    techs = validators.validate_technologies(args.get("technologies", ""))
    results: dict[str, dict[str, Any]] = {}
    base_params = {
        "has_exploits": True,
        "min_cvss": 7.0,
        "sort": "epss_desc",
        "per_page": 10,
    }
    for tech in techs:
        try:
            # Strategy 1: exact product match (works for single-word CPE names)
            data = api_client.search_vulns({**base_params, "product": tech})
            if data.get("total", 0) > 0:
                results[tech] = data
                continue
            # Strategy 2: full-text search (catches natural names like "apache httpd")
            data = api_client.search_vulns({**base_params, "q": tech})
            results[tech] = data
        except api_client.APIError as exc:
            logger.warning("audit_stack: lookup failed for %r: %s", tech, exc)
            results[tech] = {"total": 0, "items": [], "lookup_failed": True}
    return formatters.format_stack_audit(results)


def _tool_generate_finding(args: dict[str, Any]) -> str:
    cve_id = validators.validate_vuln_id(args.get("cve_id", ""))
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


def _pick_main_file(files: list[dict[str, Any]]) -> str | None:
    """Auto-select the most relevant exploit file."""
    code_exts = {".py", ".rb", ".go", ".c", ".cpp", ".java", ".js", ".pl", ".php", ".sh", ".ps1"}
    code_files = [f for f in files if any(f["path"].endswith(ext) for ext in code_exts)]
    readable_files = [f for f in files if (f.get("type") or "").lower() != "image"]

    for pattern in ("exploit", "poc", "main", "scan", "vuln", "rce"):
        for f in code_files:
            if pattern in f["path"].lower():
                return str(f["path"])

    if code_files:
        return str(max(code_files, key=lambda f: f.get("size", 0))["path"])

    non_readme = [f for f in readable_files if "readme" not in f["path"].lower()]
    if non_readme:
        return str(max(non_readme, key=lambda f: f.get("size", 0))["path"])

    if readable_files:
        return str(max(readable_files, key=lambda f: f.get("size", 0))["path"])

    return None


# ---------------------------------------------------------------------------
# Entry point — stdio transport
# ---------------------------------------------------------------------------


async def _run_stdio() -> None:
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


# ---------------------------------------------------------------------------
# Entry point — Streamable HTTP transport (MCP spec 2025-03-26)
# ---------------------------------------------------------------------------


def _run_http_server(
    *,
    host: str,
    port: int,
    stateless: bool,
) -> None:
    """Start the MCP server with Streamable HTTP transport.

    All HTTP-specific imports are deferred so that ``pip install eip-mcp``
    (without the ``[http]`` extra) keeps working for stdio-only users.
    """
    try:
        import contextlib
        from collections.abc import AsyncIterator

        import uvicorn
        from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
        from mcp.server.transport_security import TransportSecuritySettings
        from starlette.applications import Starlette
        from starlette.middleware.cors import CORSMiddleware
        from starlette.responses import JSONResponse
        from starlette.routing import Mount
        from starlette.types import Receive, Scope, Send
    except ImportError as exc:
        logger.error(
            "Streamable HTTP transport requires additional packages.  "
            "Install them with:  pip install 'eip-mcp[http]'"
        )
        raise SystemExit(1) from exc

    # ------------------------------------------------------------------
    # DNS-rebinding protection  (MCP spec §Streamable HTTP / Security)
    #
    # The Host header MUST match one of the expected values.  The Origin
    # header (sent by browsers) MUST be in the allow-list when present;
    # native MCP clients omit it, which is accepted by default.
    # ------------------------------------------------------------------
    # NOTE: Binding addresses like 0.0.0.0 / :: mean "all interfaces" and are
    # not meaningful (or safe) Host header values to allow by default.
    #
    # If a user binds to 0.0.0.0/:: and wants remote access, they MUST
    # explicitly set EIP_MCP_ALLOWED_HOSTS to the hostname/IP clients will use.
    allowed_hosts: set[str] = set()
    bind_all = host in ("0.0.0.0", "::")
    if not bind_all:
        allowed_hosts.add(f"{host}:{port}")

    # Local convenience aliases when binding to loopback or all interfaces.
    if host in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "::"):
        for alias in ("127.0.0.1", "localhost"):
            allowed_hosts.add(f"{alias}:{port}")

    # IPv6 loopback Host header may be bracketed.
    if host in ("::1", "::"):
        allowed_hosts.add(f"::1:{port}")
        allowed_hosts.add(f"[::1]:{port}")

    extra_hosts = os.environ.get("EIP_MCP_ALLOWED_HOSTS", "")
    for h in extra_hosts.split(","):
        h = h.strip()
        if h:
            allowed_hosts.add(h)

    allowed_origins: list[str] = []
    extra_origins = os.environ.get("EIP_MCP_ALLOWED_ORIGINS", "")
    for o in extra_origins.split(","):
        o = o.strip()
        if o:
            allowed_origins.append(o)

    security_settings = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=sorted(allowed_hosts),
        allowed_origins=allowed_origins,
    )

    # ------------------------------------------------------------------
    # Session manager
    # ------------------------------------------------------------------
    sm_kwargs: dict[str, Any] = {
        "app": server,
        "json_response": False,
        "stateless": stateless,
        "security_settings": security_settings,
    }
    # session_idle_timeout was added in a later SDK release; use it when
    # available so stateful sessions auto-expire after 30 minutes of idle.
    import inspect

    _sm_params = inspect.signature(StreamableHTTPSessionManager.__init__).parameters
    if "session_idle_timeout" in _sm_params and not stateless:
        sm_kwargs["session_idle_timeout"] = 1800.0

    session_manager = StreamableHTTPSessionManager(**sm_kwargs)

    async def handle_mcp(scope: Scope, receive: Receive, send: Send) -> None:
        await session_manager.handle_request(scope, receive, send)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with session_manager.run():
            logger.warning(
                "eip-mcp v%s  transport=streamable-http  "
                "endpoint=http://%s:%d/mcp  mode=%s  "
                "rate_limit=%s calls/%ss  max_concurrency=%s",
                __version__,
                host,
                port,
                "stateless" if stateless else "stateful",
                _MAX_CALLS if _MAX_CALLS > 0 else "disabled",
                _CALL_PERIOD_S,
                _MAX_CONCURRENCY if _MAX_CONCURRENCY > 0 else "disabled",
            )
            yield

    # ------------------------------------------------------------------
    # Request body size limit (1 MB)
    # ------------------------------------------------------------------
    _MAX_BODY_BYTES = 1_048_576

    _BODY_TOO_LARGE = JSONResponse(
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request too large"}},
        status_code=413,
    )

    class _BodySizeLimitMiddleware:
        """Reject HTTP requests whose body exceeds the limit.

        We check Content-Length when present, but also enforce the cap for
        chunked/streamed requests by buffering up to the maximum and rejecting
        anything larger.
        """

        def __init__(self, app: Any) -> None:
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                await self.app(scope, receive, send)
                return

            # Fast path: reject based on Content-Length when present.
            for key, value in scope.get("headers", []):
                if key == b"content-length":
                    try:
                        if int(value) > _MAX_BODY_BYTES:
                            await _BODY_TOO_LARGE(scope, receive, send)
                            return
                    except (ValueError, TypeError):
                        pass
                    break

            # Enforce for chunked/streamed requests by buffering up to the cap.
            body_parts: list[bytes] = []
            total = 0
            more_body = True
            tail_message: Any | None = None

            # Only pre-read when the request might have a body.
            method = (scope.get("method") or "").upper()
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                while more_body:
                    message = await receive()
                    mtype = message.get("type")

                    if mtype == "http.disconnect":
                        return
                    if mtype != "http.request":
                        # Unexpected message type; replay it to the downstream app.
                        tail_message = message
                        break

                    chunk = message.get("body", b"") or b""
                    total += len(chunk)
                    if total > _MAX_BODY_BYTES:
                        # Drain the remainder to keep the connection tidy.
                        while message.get("more_body", False):
                            message = await receive()
                            if message.get("type") != "http.request":
                                break
                        await _BODY_TOO_LARGE(scope, receive, send)
                        return

                    body_parts.append(chunk)
                    more_body = bool(message.get("more_body", False))

            if body_parts or tail_message is not None:
                buffered = b"".join(body_parts)
                queue: list[Any] = [{"type": "http.request", "body": buffered, "more_body": False}]
                if tail_message is not None:
                    queue.append(tail_message)

                async def replay_receive() -> Any:
                    if queue:
                        return queue.pop(0)
                    return await receive()

                await self.app(scope, replay_receive, send)
                return

            await self.app(scope, receive, send)

    # ------------------------------------------------------------------
    # Suppress Pydantic/MCP-SDK validation internals in error responses
    # ------------------------------------------------------------------
    _GENERIC_PARSE_ERROR = JSONResponse(
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid request"}},
        status_code=400,
    )

    class _ErrorSanitiserMiddleware:
        """Replace verbose 400/422 error bodies with a generic JSON-RPC error.

        The MCP SDK returns detailed Pydantic validation errors for
        malformed JSON-RPC messages.  These leak internal class names and
        framework versions — replace them with a generic message.
        """

        def __init__(self, app: Any) -> None:
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                await self.app(scope, receive, send)
                return

            response_started = False
            status_code = 200

            async def send_wrapper(message: Any) -> None:
                nonlocal response_started, status_code
                if message["type"] == "http.response.start":
                    status_code = message.get("status", 200)
                    if status_code in (400, 422):
                        # Suppress — we'll send our own response instead.
                        response_started = True
                        return
                if message["type"] == "http.response.body" and response_started:
                    await _GENERIC_PARSE_ERROR(scope, receive, send)
                    return
                await send(message)

            await self.app(scope, receive, send_wrapper)

    starlette_app = Starlette(
        debug=False,
        routes=[Mount("/mcp", app=handle_mcp)],
        lifespan=lifespan,
    )

    # CORS — only the explicitly allowed origins may make cross-origin
    # requests.  Native MCP clients (non-browser) are unaffected.
    cors_app = CORSMiddleware(
        starlette_app,
        allow_origins=allowed_origins,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=[
            "Content-Type",
            "Accept",
            "Mcp-Session-Id",
            "Last-Event-Id",
            "Mcp-Protocol-Version",
        ],
        expose_headers=["Mcp-Session-Id"],
    )

    # Wrap: body-size check → error sanitiser → CORS → Starlette
    secured_app = _BodySizeLimitMiddleware(_ErrorSanitiserMiddleware(cors_app))

    uvicorn.run(
        secured_app,
        host=host,
        port=port,
        log_level="warning",
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="eip-mcp",
        description="MCP server for the Exploit Intelligence Platform",
    )
    p.add_argument(
        "--version",
        "-V",
        action="version",
        version=f"eip-mcp {__version__}",
    )
    p.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=os.environ.get("EIP_MCP_TRANSPORT", "stdio"),
        help=("Transport protocol (default: stdio).  Env: EIP_MCP_TRANSPORT"),
    )
    p.add_argument(
        "--host",
        default=os.environ.get("EIP_MCP_HOST", "127.0.0.1"),
        help=("Bind address for HTTP transport (default: 127.0.0.1).  Env: EIP_MCP_HOST"),
    )
    p.add_argument(
        "--port",
        type=int,
        default=_int_env("EIP_MCP_PORT", 8080),
        help=("Bind port for HTTP transport (default: 8080).  Env: EIP_MCP_PORT"),
    )
    p.add_argument(
        "--stateless",
        action="store_true",
        default=os.environ.get("EIP_MCP_STATELESS", "").lower() in ("1", "true", "yes"),
        help=("Disable session tracking (enables horizontal scaling).  Env: EIP_MCP_STATELESS"),
    )
    return p.parse_args()


def main() -> None:
    """Entry point for the MCP server."""
    args = _parse_args()

    if args.transport == "streamable-http":
        _run_http_server(
            host=args.host,
            port=args.port,
            stateless=args.stateless,
        )
    else:
        asyncio.run(_run_stdio())


if __name__ == "__main__":
    main()
