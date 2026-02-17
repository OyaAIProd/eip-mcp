# eip-mcp

An MCP (Model Context Protocol) server that gives AI assistants access to the [Exploit Intelligence Platform](https://exploit-intel.com) — 335K+ vulnerabilities and 164K+ exploits from NVD, CISA KEV, EPSS, ExploitDB, Metasploit, GitHub, and more.

## What This Enables

With this MCP server, your AI assistant (Cursor, Claude Desktop, etc.) can:

- **Search vulnerabilities** with full filters (severity, vendor, product, exploit availability, EPSS scores)
- **Get CVE intelligence briefs** with ranked exploits, affected products, and Nuclei dorks
- **Read exploit source code** directly in the AI context
- **Audit your tech stack** for exploitable vulnerabilities in a single call
- **Generate pentest report findings** in Markdown from real CVE data
- **Warn about trojan exploits** flagged by AI analysis

## Tools

| Tool | Description |
|---|---|
| `search_vulnerabilities` | Search CVEs with 13+ filters (severity, vendor, product, ecosystem, CWE, CVSS/EPSS thresholds, KEV, Nuclei) |
| `get_vulnerability` | Full intelligence brief: CVSS, EPSS, KEV, ranked exploits (grouped by Metasploit/verified/PoC/trojan), products, references |
| `get_exploit_code` | Retrieve exploit source code by ID (auto-selects main file, 50KB cap) |
| `get_nuclei_templates` | Nuclei scanner templates with Shodan, FOFA, and Google dork queries |
| `get_platform_stats` | Platform-wide counts (335K vulns, 164K exploits, 1.5K KEV, 402 Nuclei templates) |
| `check_health` | API health and data freshness for all 11 ingestion sources |
| `audit_stack` | Audit a comma-separated tech stack for exploitable CVEs, sorted by risk |
| `generate_finding` | Generate a Markdown pentest report finding from a CVE |

## Setup

### 1. Install

```bash
cd eip-mcp
pip install -e .
```

Or with a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### 2. Configure Cursor

Add to `.cursor/mcp.json` in your workspace (or globally at `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "eip": {
      "command": "/path/to/your/venv/bin/python3",
      "args": ["-m", "eip_mcp"],
      "env": {}
    }
  }
}
```

Replace `/path/to/your/venv/bin/python3` with the actual path to your Python interpreter.

### 3. Configure Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "eip": {
      "command": "/path/to/your/venv/bin/python3",
      "args": ["-m", "eip_mcp"],
      "env": {}
    }
  }
}
```

### 4. Verify

After restarting Cursor or Claude Desktop, the AI should have access to 8 new tools. Try asking:

> "Search for critical Fortinet vulnerabilities with public exploits"

> "Give me full details on CVE-2024-3400"

> "Audit this stack for vulnerabilities: nginx, postgresql, node.js"

## Example Interactions

### "What critical Fortinet vulns should I worry about?"

The AI calls `search_vulnerabilities` with `vendor=fortinet, severity=critical, has_exploits=true, sort=epss_desc` and gets:

```
Found 35 vulnerabilities (page 1/12):

  CVE-2018-13379  CRITICAL  CVSS:9.1  EPSS:94.5%  Exploits:58 [KEV]
    Fortinet FortiProxy < 1.2.9 - Path Traversal

  CVE-2022-40684  CRITICAL  CVSS:9.8  EPSS:94.4%  Exploits:64 [KEV]
    Fortinet FortiProxy < 7.0.7 - Authentication Bypass

  CVE-2023-48788  CRITICAL  CVSS:9.8  EPSS:94.2%  Exploits:9 [KEV] [NUCLEI]
    Fortinet FortiClient Endpoint Management Server - SQL Injection
```

### "Tell me about CVE-2019-0708"

The AI calls `get_vulnerability` and gets a full brief including trojan detection:

```
============================================================
CVE-2019-0708  [CRITICAL]  [KEV]
============================================================
Title: BlueKeep RDP Remote Windows Kernel Use After Free
CVSS: 9.8  EPSS: 94.5% (100.0th percentile)

EXPLOITS (487 total):
  METASPLOIT MODULES:
    - cve_2019_0708_bluekeep_rce.rb  [ruby]  Rank: manual
    - cve_2019_0708_bluekeep.rb  [ruby]
  VERIFIED (ExploitDB):
    - EDB-47416  [ruby]  verified
  PROOF OF CONCEPT:
    - ★1187  nomisec  Ekultek/BlueKeep  working_poc
    - ★914   nomisec  robertdavidgraham/rdpscan  scanner
    ...
  *** SUSPICIOUS / TROJAN ***:
    - WARNING: ttsite/CVE-2019-0708-  [TROJAN] — flagged by AI analysis
  + 360 more from trickest (low quality, hidden by default)
```

### "Audit our stack: nginx, postgresql, redis"

The AI calls `audit_stack` and gets a prioritized risk report:

```
STACK AUDIT RESULTS
========================================

--- NGINX (66 exploitable CVEs) ---
  CVE-2023-44487  HIGH  CVSS:7.5  EPSS:94.4%  Exploits:22 [KEV]
    HTTP/2 Rapid Reset DoS
  CVE-2013-2028  CVSS:--  EPSS:92.8%  Exploits:25
    Nginx < 1.4.0 - Out-of-Bounds Write
  ...

--- POSTGRESQL (3 exploitable CVEs) ---
  CVE-2019-9193  CRITICAL  CVSS:9.8  EPSS:93.2%  Exploits:15
    PostgreSQL COPY FROM PROGRAM - Command Execution
  ...
```

### "Write a finding for CVE-2024-3400"

The AI calls `generate_finding` and produces a ready-to-paste pentest finding:

```markdown
# CVE-2024-3400: Palo Alto Networks PAN-OS Unauthenticated Remote Code Execution

**Severity:** CRITICAL
**CVSS v3 Score:** 10.0  (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)
**EPSS Score:** 94.3% probability of exploitation
**CISA KEV:** Yes — confirmed actively exploited in the wild
**CWE:** CWE-77, CWE-20

## Description
A command injection as a result of arbitrary file creation vulnerability in the
GlobalProtect feature of Palo Alto Networks PAN-OS software...

## Exploit Availability (43 public exploits)
- **Metasploit:** panos_telemetry_cmd_exec.rb  (rank: excellent)

## References
- https://security.paloaltonetworks.com/CVE-2024-3400
- https://unit42.paloaltonetworks.com/cve-2024-3400/
```

## Security Model

This MCP server runs locally and proxies requests to the public EIP API over HTTPS. Security is enforced at every layer:

### Input Validation

Every tool parameter passes through strict validation before reaching the API:

- **CVE IDs**: Regex `^CVE-\d{4}-\d{4,7}$` — rejects malformed IDs
- **Exploit IDs**: Positive integers only, capped at 2^31
- **Strings**: Max 200 chars, control characters and null bytes rejected
- **Numerics**: CVSS 0-10, EPSS 0-1, per_page 1-25
- **Enums**: Severity, sort, ecosystem validated against allowlists
- **File paths**: `..`, absolute paths, null bytes, home expansion all blocked
- **Technology names**: Alphanumeric + dots/hyphens/spaces only, max 5 items

### Response Safety

- Exploit code capped at 50KB to prevent context window flooding
- All responses are plain text (no HTML, no executable content)
- Error messages are generic (no internal API structure leakage)
- Trojan/suspicious exploits are explicitly flagged in output

### Network Safety

- API base URL hardcoded to `https://exploit-intel.com` (not configurable via tool params)
- TLS verification enabled (no `verify=False`)
- 30-second timeout on all API calls
- Optional API key via `EIP_API_KEY` environment variable (never logged or exposed)

## API Key (Optional)

For higher rate limits, set an API key:

```json
{
  "mcpServers": {
    "eip": {
      "command": "/path/to/python3",
      "args": ["-m", "eip_mcp"],
      "env": {
        "EIP_API_KEY": "your-key-here"
      }
    }
  }
}
```

No API key is required. The public API allows 60 requests/minute.

## Dependencies

- `mcp>=1.0.0` — Official MCP Python SDK
- `httpx>=0.27.0` — HTTP client with TLS
- Python 3.10+

## License

MIT
