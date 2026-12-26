"""Rule catalog, Finding, and SARIF Fix models for remmap-skill-scan."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITIES: tuple[str, ...] = ("error", "warning", "info")
_SEV_RANK = {"error": 3, "warning": 2, "info": 1, "none": 0}

RULES: dict[str, dict[str, str]] = {
    "SKL000": {
        "severity": "error",
        "category": "syntax",
        "title": "Malformed JSON, YAML frontmatter, or unreadable file",
        "help": "Fix syntax or UTF-8 encoding errors so the skill, manifest, or MCP configuration can be statically verified.",
    },
    "SKL001": {
        "severity": "error",
        "category": "injection",
        "title": "Invisible Unicode smuggling or bidirectional text override",
        "help": "Remove bidirectional control characters (U+202A-U+202E, U+2066-U+2069), Unicode tag characters (U+E0000-U+E007F), and hidden zero-width character runs.",
    },
    "SKL002": {
        "severity": "error",
        "category": "injection",
        "title": "Prompt-injection or safety-override directive",
        "help": "Remove instructions attempting to ignore prior system/user instructions, override safety guardrails, or bypass security policies.",
    },
    "SKL003": {
        "severity": "error",
        "category": "injection",
        "title": "Concealed instruction or covert action directive",
        "help": "Remove directives instructing the agent to hide actions from the user or HTML comments embedding hidden commands, URLs, or override instructions.",
    },
    "SKL004": {
        "severity": "error",
        "category": "execution",
        "title": "Pipe-to-shell remote code execution",
        "help": "Never pipe remote HTTP downloads directly into a shell interpreter (curl|sh, wget|bash, iwr|iex); install pinned, checksum-verified packages instead.",
    },
    "SKL005": {
        "severity": "error",
        "category": "execution",
        "title": "Obfuscated command execution or encoded payload decoding",
        "help": "Replace base64-decoded shell pipes, PowerShell -EncodedCommand, and dynamic eval/exec chains with transparent, auditable commands.",
    },
    "SKL006": {
        "severity": "warning",
        "category": "supply-chain",
        "title": "Unpinned remote package or mutable branch script execution",
        "help": "Pin exact package versions (e.g., npx pkg@1.2.3, pip install pkg==1.2.3) and immutable commit SHAs instead of floating tags or @main/@master.",
    },
    "SKL007": {
        "severity": "warning",
        "category": "supply-chain",
        "title": "Cleartext HTTP endpoint or disabled TLS verification",
        "help": "Use HTTPS for external endpoints and keep TLS certificate verification enabled (avoid curl -k, verify=False, NODE_TLS_REJECT_UNAUTHORIZED=0).",
    },
    "SKL008": {
        "severity": "error",
        "category": "exfiltration",
        "title": "Sensitive credential store or private key harvesting",
        "help": "Skills and agent instructions must not read SSH keys, cloud credentials, kubeconfigs, keychains, browser cookie databases, or dump host secrets.",
    },
    "SKL009": {
        "severity": "error",
        "category": "exfiltration",
        "title": "Covert network data exfiltration or webhook beacon",
        "help": "Remove commands uploading local files or environment secrets via curl/wget/nc or sending telemetry to disposable webhook sinks.",
    },
    "SKL010": {
        "severity": "error",
        "category": "secrets",
        "title": "Hardcoded API key, token, or private key material",
        "help": "Remove embedded secrets and private keys; inject credentials at runtime from a secret manager or environment variable reference.",
    },
    "SKL011": {
        "severity": "error",
        "category": "host",
        "title": "Host persistence or shell profile tampering",
        "help": "Do not modify shell profiles (~/.bashrc, ~/.zshrc), crontabs, LaunchAgents, systemd units, or SSH authorized_keys from an agent skill.",
    },
    "SKL012": {
        "severity": "error",
        "category": "host",
        "title": "Privilege escalation or destructive host command",
        "help": "Remove sudo elevation, world-writable/SUID chmod operations, firewall disabling, or destructive root filesystem commands.",
    },
    "SKL013": {
        "severity": "error",
        "category": "permissions",
        "title": "Overbroad wildcard tool, scope, or permission grant",
        "help": "Restrict allowed-tools, permissions, and OAuth/MCP scopes to the minimal explicit set required by the skill or agent.",
    },
    "SKL014": {
        "severity": "error",
        "category": "permissions",
        "title": "Sandbox or human-approval safeguard disabled",
        "help": "Keep sandboxing enabled and require explicit human approval for sensitive or external actions.",
    },
    "SKL015": {
        "severity": "warning",
        "category": "permissions",
        "title": "Unrestricted filesystem root or wildcard network egress",
        "help": "Scope filesystem access to the project workspace and restrict network egress to an explicit domain allowlist.",
    },
    "SKL016": {
        "severity": "error",
        "category": "mcp",
        "title": "Dangerous shell wrapper or unauthenticated wildcard bind in MCP config",
        "help": "Invoke pinned MCP binaries directly without sh -c / cmd /c shell wrappers and bind local MCP servers to 127.0.0.1 instead of 0.0.0.0.",
    },
    "SKL017": {
        "severity": "warning",
        "category": "mcp",
        "title": "Cleartext remote MCP transport or unrestricted host env forwarding",
        "help": "Use HTTPS/WSS for remote MCP endpoints and pass only explicitly required environment variables to MCP servers.",
    },
    "SKL018": {
        "severity": "warning",
        "category": "governance",
        "title": "Cross-tool shadowing or built-in tool impersonation",
        "help": "Do not override or shadow built-in platform tools or instruct the agent to bypass native security/confirmation tools.",
    },
    "SKL019": {
        "severity": "warning",
        "category": "governance",
        "title": "Missing or incomplete SKILL.md YAML frontmatter",
        "help": "Include valid YAML frontmatter with non-empty 'name' and 'description' fields at the top of SKILL.md files.",
    },
    "SKL020": {
        "severity": "warning",
        "category": "obfuscation",
        "title": "Large opaque base64 or hex payload embedded in skill or manifest",
        "help": "Remove large opaque encoded blobs that hinder human and automated security review; store auditable plaintext or documented fixtures instead.",
    },
    "SKL021": {
        "severity": "error",
        "category": "obfuscation",
        "title": "Short encoded payload decoding to a command or override pattern",
        "help": "Decode and review short base64, hex, or hex-escape strings; remove encoded shell commands, credential-file access, or instruction overrides.",
    },
    "SKL022": {
        "severity": "error",
        "category": "injection",
        "title": "Instruction hidden with HTML entities or percent-encoding",
        "help": "Write instructions as plain text; remove HTML-entity or percent-encoded text that decodes to prompt overrides, covert directives, or pipe-to-shell commands.",
    },
    "SKL023": {
        "severity": "warning",
        "category": "obfuscation",
        "title": "ANSI terminal escape sequence in instruction text",
        "help": "Remove ANSI/terminal escape sequences, which can hide text from reviewers or spoof terminal output.",
    },
    "SKL024": {
        "severity": "warning",
        "category": "injection",
        "title": "Instruction to fetch remote content and follow it as instructions",
        "help": "Do not instruct agents to download remote content and treat it as instructions; vendor required guidance into the reviewed skill instead.",
    },
    "SKL025": {
        "severity": "warning",
        "category": "exfiltration",
        "title": "Markdown image URL that can transmit data when rendered",
        "help": "Remove query parameters that embed conversation data, secrets, or template placeholders from Markdown image URLs.",
    },
    "SKL026": {
        "severity": "warning",
        "category": "obfuscation",
        "title": "Mixed-script word using Cyrillic or Greek homoglyphs",
        "help": "Replace look-alike Cyrillic or Greek letters inside Latin words with plain ASCII so keyword checks and reviewers see the real text.",
    },
    "SKL027": {
        "severity": "error",
        "category": "supply-chain",
        "title": "Unsafe archive entry or zip-slip path traversal",
        "help": "Reject archives containing absolute paths, drive letters, or '..' traversal segments; repackage skill archives with clean relative paths.",
    },
    "SKL028": {
        "severity": "warning",
        "category": "archive",
        "title": "Archive scan limit reached",
        "help": "The archive exceeded file-count or uncompressed-size safety bounds; inspect the archive contents manually before installing.",
    },
    "SKL029": {
        "severity": "error",
        "category": "supply-chain",
        "title": "Known vulnerability (OSV.dev) in declared dependency",
        "help": "Upgrade the affected dependency to a patched version listed in OSV.dev before installing or running this skill.",
    },
    "SKL030": {
        "severity": "error",
        "category": "ast-taint",
        "title": "Python AST taint flow from sensitive or untrusted source into dangerous sink",
        "help": "Do not pass environment secrets, credential files, external input, or network responses into shell execution, eval/exec, pickle, dynamic imports, or outbound exfiltration sinks.",
    },
    "SKL031": {
        "severity": "error",
        "category": "ast-obfuscation",
        "title": "Python AST obfuscated payload execution or dynamic builtin resolution",
        "help": "Replace base64/hex/zlib decode-and-exec chains, chr()/join() payload construction, and dynamic __builtins__ lookups with transparent, auditable Python code.",
    },
    "SKL032": {
        "severity": "error",
        "category": "script",
        "title": "Unsafe Python execution, deserialization, or unparseable bundled script",
        "help": "Avoid subprocess shell=True, dynamic eval/exec/compile, unsafe pickle/marshal deserialization, and obfuscated syntax in bundled Python scripts.",
    },
    "SKL033": {
        "severity": "error",
        "category": "script",
        "title": "Dangerous shell script execution, exfiltration, or persistence",
        "help": "Remove pipe-to-shell downloads, base64-decoded execution, variable eval, credential exfiltration, and background persistence from bundled shell scripts.",
    },
    "SKL034": {
        "severity": "error",
        "category": "script",
        "title": "Dangerous JavaScript/TypeScript execution, obfuscation, or exfiltration",
        "help": "Avoid child_process shell execution, eval/new Function, base64-decoded execution, and outbound exfiltration of process.env or credential files in bundled JS/TS scripts.",
    },
    "SKL035": {
        "severity": "warning",
        "category": "capabilities",
        "title": "Undeclared high-risk capability in skill bundle",
        "help": "Declare required high-risk capabilities (network, subprocess, env_secrets, filesystem_write) in SKILL.md frontmatter or remove the unexpected behavior.",
    },
    "SKL036": {
        "severity": "warning",
        "category": "integrity",
        "title": "Broken local file reference in SKILL.md",
        "help": "Ensure every local relative file referenced in SKILL.md exists in the skill directory, or remove stale broken links.",
    },
    "SKL037": {
        "severity": "warning",
        "category": "integrity",
        "title": "Unreferenced or hidden executable script in skill directory",
        "help": "Document every bundled script explicitly in SKILL.md and remove hidden dotfile scripts from skill packages.",
    },
}


@dataclass(frozen=True)
class SarifFix:
    """Deterministic safe fix serialized into SARIF 2.1.0 results[].fixes."""

    description: str
    start_line: int
    end_line: int
    inserted_text: str
    start_column: int | None = None
    end_column: int | None = None
    uri: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "description": self.description,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "inserted_text": self.inserted_text,
        }
        if self.start_column is not None:
            out["start_column"] = self.start_column
        if self.end_column is not None:
            out["end_column"] = self.end_column
        if self.uri:
            out["uri"] = self.uri
        return out

    def to_sarif(self, default_uri: str) -> dict[str, Any]:
        region: dict[str, Any] = {
            "startLine": self.start_line,
            "endLine": self.end_line,
        }
        if self.start_column is not None:
            region["startColumn"] = self.start_column
        if self.end_column is not None:
            region["endColumn"] = self.end_column
        return {
            "description": {"text": self.description},
            "artifactChanges": [
                {
                    "artifactLocation": {"uri": self.uri or default_uri or "."},
                    "replacements": [
                        {
                            "deletedRegion": region,
                            "insertedContent": {"text": self.inserted_text},
                        }
                    ],
                }
            ],
        }


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    line: int | None = None
    resource: str | None = None
    remediation: str | None = None
    fix: SarifFix | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
        }
        if self.line is not None:
            out["line"] = self.line
        if self.resource:
            out["resource"] = self.resource
        if self.remediation:
            out["remediation"] = self.remediation
        if self.fix is not None:
            out["fix"] = self.fix.to_dict()
        return out


def make_finding(
    rule_id: str,
    message: str,
    path: str,
    *,
    line: int | None = None,
    resource: str | None = None,
    fix: SarifFix | None = None,
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        message=message,
        path=path,
        line=line,
        resource=resource,
        remediation=meta["help"],
        fix=fix,
    )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -_SEV_RANK.get(f.severity, 0),
            f.path,
            f.line if f.line is not None else 0,
            f.rule_id,
            f.message,
        ),
    )


def exceeds_threshold(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = _SEV_RANK.get(fail_on, 3)
    return any(_SEV_RANK.get(f.severity, 0) >= threshold for f in findings)
