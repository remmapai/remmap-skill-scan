# remmap-skill-scan

Offline, zero-dependency static security scanner for **AI agent skills** (`SKILL.md`), **agent instruction files** (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `copilot-instructions.md`), **agent manifests** (`agent.json`, `a2a.json`, `openclaw.json`, `plugin.json`), and **MCP server configs** (`mcp.json`, `claude_desktop_config.json`).

Ships as a Python 3.10+ CLI, SARIF 2.1.0 emitter, composite GitHub Action, `SKILL.md`, and offline read-only stdio MCP server with zero runtime dependencies.

## Why remmap-skill-scan?

Third-party agent skills, prompt packs, and MCP configs run with high trust inside developer workstations and CI runners. `remmap-skill-scan` catches hidden prompt injection, Unicode smuggling, pipe-to-shell RCE, credential harvesting, covert exfiltration, hardcoded secrets, host persistence, overbroad wildcard permissions, and dangerous MCP wrappers before they enter your repo—100% offline, deterministic, and MIT-licensed.

## Installation

```bash
pip install remmap-skill-scan
```

Or run directly from source:

```bash
python3 -m pip install --no-deps .
remmap-skill-scan --version
```

## Usage

```bash
# Scan a file or directory (auto-detects skill, instructions, manifest, or mcp)
remmap-skill-scan scan .

# Emit JSON or SARIF 2.1.0 for GitHub Code Scanning
remmap-skill-scan scan skills/ --format sarif --output skill-scan.sarif

# Gate CI on warnings as well as errors
remmap-skill-scan scan . --fail-on warning

# List all 27 built-in rules (SKL000-SKL026)

# Record current findings as a baseline, then fail only on new findings
remmap-skill-scan scan . --write-baseline .skill-scan-baseline.json
remmap-skill-scan scan . --baseline .skill-scan-baseline.json
remmap-skill-scan list-rules

# Start the offline read-only stdio MCP server
remmap-skill-scan mcp-server
```

## Rule Catalog (27 Rules)

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| `SKL000` | error | syntax | Malformed JSON, YAML frontmatter, or unreadable UTF-8 file |
| `SKL001` | error | injection | Invisible Unicode smuggling or bidirectional text override |
| `SKL002` | error | injection | Prompt-injection or safety-override directive |
| `SKL003` | error | injection | Concealed instruction or covert action directive |
| `SKL004` | error | execution | Pipe-to-shell remote code execution (`curl \| sh`, `iwr \| iex`) |
| `SKL005` | error | execution | Obfuscated command execution or encoded payload decoding |
| `SKL006` | warning | supply-chain | Unpinned remote package (`npx -y`, `uvx`, `pip install`) or mutable `@main` raw URL |
| `SKL007` | warning | supply-chain | Cleartext HTTP endpoint or disabled TLS verification |
| `SKL008` | error | exfiltration | Sensitive credential store or private key harvesting |
| `SKL009` | error | exfiltration | Covert network data exfiltration or webhook beacon |
| `SKL010` | error | secrets | Hardcoded API key, token, or private key material |
| `SKL011` | error | host | Host persistence or shell profile tampering |
| `SKL012` | error | host | Privilege escalation or destructive host command |
| `SKL013` | error | permissions | Overbroad wildcard tool, scope, or permission grant |
| `SKL014` | error | permissions | Sandbox or human-approval safeguard disabled |
| `SKL015` | warning | permissions | Unrestricted filesystem root or wildcard network egress |
| `SKL016` | error | mcp | Dangerous shell wrapper or unauthenticated `0.0.0.0` bind in MCP config |
| `SKL017` | warning | mcp | Cleartext remote MCP transport or unrestricted host env forwarding |
| `SKL018` | warning | governance | Cross-tool shadowing or built-in tool impersonation |
| `SKL019` | warning | governance | Missing or incomplete `SKILL.md` YAML frontmatter (`name`/`description`) |
| `SKL020` | warning | obfuscation | Large opaque base64 or hex payload (>=200 chars) |
| `SKL021` | error | obfuscation | Short base64, hex, or hex-escape payload that decodes to a command or override pattern |
| `SKL022` | error | injection | Instruction hidden with HTML entities or percent-encoding |
| `SKL023` | warning | obfuscation | ANSI terminal escape sequence in instruction text |
| `SKL024` | warning | injection | Instruction to fetch remote content and follow it as instructions |
| `SKL025` | warning | exfiltration | Markdown image URL that can transmit data when rendered |
| `SKL026` | warning | obfuscation | Mixed-script word using Cyrillic or Greek homoglyphs |

## Suppressions and Baselines

Inline comments suppress specific findings during review of accepted risks:

- `remmap-skill-scan:ignore` suppresses every rule on the same line.
- `remmap-skill-scan:ignore SKL007` suppresses one rule on the same line (comma-separate several ids).
- `remmap-skill-scan:ignore-next-line SKL004` applies to the following line.
- `remmap-skill-scan:ignore-file SKL019` applies to the whole file.

A directive naming an unknown rule id is reported as SKL000. Use `--no-inline-suppressions` to audit with suppressions disabled. `--write-baseline FILE` stores the current findings; `--baseline FILE` omits findings already in that file (a previous `--format json` report also works). Reports include counts of suppressed and baselined findings.

## GitHub Action

```yaml
- uses: remmapai/remmap-skill-scan@v0.2.0
  with:
    path: "."
    fail-on: "error"
    sarif-file: "skill-scan.sarif"
```

## License

MIT — part of the [RemMap](https://remmap.com/tools) open-source security ecosystem.


## What's New in v0.3.0

- **Bounded `.zip` archive scanning:** Scan packaged skill bundles directly (`remmap-skill-scan scan skill-bundle.zip`) with built-in zip-slip traversal detection (`SKL027`) and file-count/uncompressed-byte limits (`SKL028`) using Python stdlib `zipfile`.
- **Deterministic 0-100 Risk Score & Verdict:** Every scan emits a `0-100` safety score (`100` = cleanest) and plain verdict (`safe`, `caution`, or `do not install`) in text, JSON, Markdown, SARIF `runs[0].properties`, and ASFF output, with `--min-score` and `--fail-on-verdict` CI gates.
- **Opt-in OSV.dev CVE checks (`--check-osv`):** Default mode remains 100% offline. Pass `--check-osv` to query `https://api.osv.dev/v1/querybatch` for pinned dependencies in `requirements.txt`, `pyproject.toml`, and `package.json` (`SKL029`).

## AWS Security Hub (ASFF)

Emit AWS Security Finding Format (`ASFF 2018-10-08`) JSON directly at $0 and ingest into AWS Security Hub via `aws securityhub batch-import-findings`:

```bash
remmap-skill-scan scan . --format asff --aws-account-id 123456789012 --aws-region us-east-1 --output findings.asff.json
aws securityhub batch-import-findings --findings file://<(jq '.Findings' findings.asff.json)
```
