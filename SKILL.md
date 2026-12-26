---
name: remmap-skill-scan
description: Offline, zero-dependency static security scanner for AI agent skills (SKILL.md), instruction files (AGENTS.md, CLAUDE.md, .cursorrules), agent manifests, and MCP configs with SARIF 2.1.0 output and stdio MCP server.
---

# remmap-skill-scan

Use `remmap-skill-scan` to statically scan AI agent skill files, repository instruction files, agent manifests, and MCP server configurations offline with zero external dependencies.

## Quick Commands

```bash
# Scan a repository or specific skill/manifest file (auto-detects kind)
remmap-skill-scan scan path/to/skills/

# Output SARIF 2.1.0 for GitHub Code Scanning
remmap-skill-scan scan . --format sarif --output skill-scan.sarif

# Compare against a baseline of accepted findings
remmap-skill-scan scan . --baseline .skill-scan-baseline.json

# Gate CI on warnings and errors
remmap-skill-scan scan . --fail-on warning

# List all 38 security rules (SKL000-SKL037)
remmap-skill-scan list-rules

# Run as an offline read-only stdio MCP server
remmap-skill-scan mcp-server
```

## MCP Tools

- `scan_content`: Scan raw `SKILL.md`, `AGENTS.md`, agent manifest, or MCP config text offline (`content`, optional `kind`, `filename`).
- `scan_path`: Scan a local file or directory path offline (`path`, optional `kind`).
- `list_rules`: Return the complete rule catalog (`SKL000`–`SKL037`).

## Exit Codes

- `0`: No findings at or above `--fail-on`.
- `1`: Usage error or unreadable path.
- `2`: One or more findings at or above `--fail-on`.
