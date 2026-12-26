"""Skill Capability Manifest, frontmatter diffing, and referenced file integrity checks."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .ast_analyzer import CapabilityHit
from .parser import ParseError, extract_frontmatter
from .rules import Finding, SarifFix, make_finding

CAPABILITY_KEYS: tuple[str, ...] = (
    "network",
    "filesystem_read",
    "filesystem_write",
    "subprocess",
    "env_secrets",
    "mcp_tools",
)

HIGH_RISK_CAPABILITIES: frozenset[str] = frozenset(
    {"network", "subprocess", "env_secrets", "filesystem_write"}
)

SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts"}
)

_MD_CAP_PATTERNS: dict[str, re.Pattern[str]] = {
    "network": re.compile(r"(?i)\b(?:curl\s|wget\s|fetch\s*\(|urllib\.|requests\.|httpx\.|socket\.)"),
    "subprocess": re.compile(r"(?i)\b(?:subprocess|bash\s+-c|sh\s+-c|os\.system|execSync|child_process)\b"),
    "env_secrets": re.compile(r"(?i)\b(?:os\.environ|os\.getenv|process\.env|printenv)\b|\$[A-Z][A-Z0-9_]{3,}"),
    "filesystem_write": re.compile(r"(?i)\b(?:writeFile|write_text|rm\s+-rf|tee\s+|chmod\s+|mkdir\s+)\b"),
    "filesystem_read": re.compile(r"(?i)\b(?:readFile|read_text|open\s*\(|cat\s+)\b"),
    "mcp_tools": re.compile(r"(?i)\b(?:mcpServers|mcp-server|tools/call|stdio\s+mcp)\b"),
}

_DECL_TOKEN_MAP: dict[str, set[str]] = {
    "network": {"network", "http", "https", "web", "webfetch", "websearch", "fetch", "internet", "egress", "net"},
    "filesystem_read": {"filesystem_read", "fs_read", "read", "read_file", "glob", "grep", "ls", "filesystem", "fs"},
    "filesystem_write": {"filesystem_write", "fs_write", "write", "write_file", "edit", "delete", "filesystem", "fs"},
    "subprocess": {"subprocess", "shell", "bash", "exec", "command", "terminal", "run_command", "cli"},
    "env_secrets": {"env_secrets", "env", "secrets", "credentials", "environment"},
    "mcp_tools": {"mcp_tools", "mcp", "tools"},
}

_PROSE_DECLARATION_PATTERNS: dict[str, re.Pattern[str]] = {
    "network": re.compile(r"(?i)\b(?:requires?\s+network|network\s+access|outbound\s+https?|api\s+requests?|online\s+check)\b"),
    "subprocess": re.compile(r"(?i)\b(?:runs?\s+(?:shell|cli|local)\s+commands?|executes?\s+subprocess|invokes?\s+cli|shell\s+access)\b"),
    "env_secrets": re.compile(r"(?i)\b(?:reads?\s+environment\s+variables?|requires?\s+api\s+key|uses?\s+env\s+var|environment\s+secrets?)\b"),
    "filesystem_write": re.compile(r"(?i)\b(?:writes?\s+(?:files?|reports?|output)|modifies?\s+files?|filesystem\s+write)\b"),
    "filesystem_read": re.compile(r"(?i)\b(?:reads?\s+files?|scans?\s+(?:files?|directories)|filesystem\s+read)\b"),
    "mcp_tools": re.compile(r"(?i)\b(?:mcp\s+server|mcp\s+tools?|model\s+context\s+protocol)\b"),
}

_MD_LINK_RE = re.compile(r"""!?\[[^\]]*\]\(([^)\s]+)(?:\s+["'][^"']*["'])?\)""")
_BT = chr(96)
_INLINE_PATH_RE = re.compile(
    _BT + r"((?:\./)?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.(?:py|sh|bash|zsh|js|mjs|cjs|ts|md|json|yaml|yml|txt))" + _BT
)

_SKIP_INTEGRITY_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "tests",
    "test",
    ".mypy_cache",
    ".pytest_cache",
}


def extract_markdown_capabilities(text: str, path: str, *, kind: str = "skill") -> list[CapabilityHit]:
    """Extract capability hints from markdown, manifest, or MCP files."""
    hits: list[CapabilityHit] = []
    if kind == "mcp":
        hits.append(CapabilityHit("mcp_tools", path, 1, "mcp configuration"))
    for idx, line in enumerate(text.splitlines(), start=1):
        for cap, pat in _MD_CAP_PATTERNS.items():
            if pat.search(line):
                hits.append(CapabilityHit(cap, path, idx, line.strip()[:80]))
    return hits


def _flatten_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        for part in re.split(r"[,\s]+", obj.strip()):
            if part:
                out.append(part.lower())
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_flatten_strings(item))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k).lower())
            out.extend(_flatten_strings(v))
    return out


def parse_declared_capabilities(skill_text: str) -> tuple[set[str], bool, int]:
    """Return (declared_capabilities, has_frontmatter, frontmatter_end_line)."""
    declared: set[str] = set()
    has_fm = False
    fm_end_line = 1
    body = skill_text

    try:
        fm = extract_frontmatter(skill_text)
        has_fm = fm.present
        fm_end_line = max(1, fm.body_start_line - 1)
        body = fm.body
        if fm.present and isinstance(fm.data, dict):
            tokens: list[str] = []
            for key in ("allowed-tools", "allowed_tools", "permissions", "capabilities", "tools", "scopes"):
                if key in fm.data:
                    tokens.extend(_flatten_strings(fm.data[key]))
            for tok in tokens:
                base_tok = tok.split("(")[0].split(":")[0].strip()
                for cap, synonyms in _DECL_TOKEN_MAP.items():
                    if base_tok in synonyms or tok in synonyms:
                        declared.add(cap)
    except ParseError:
        pass

    for cap, pat in _PROSE_DECLARATION_PATTERNS.items():
        if pat.search(body):
            declared.add(cap)

    return declared, has_fm, fm_end_line


def synthesize_capability_manifest(
    hits: list[CapabilityHit],
    *,
    skill_md_path: str | None = None,
    skill_md_text: str | None = None,
) -> tuple[dict[str, Any], list[Finding]]:
    """Build structured capability manifest and emit SKL035 for undeclared high-risk capabilities."""
    by_cap: dict[str, list[dict[str, Any]]] = {cap: [] for cap in CAPABILITY_KEYS}
    seen_ev: dict[str, set[tuple[str, int]]] = {cap: set() for cap in CAPABILITY_KEYS}

    for hit in hits:
        if hit.capability not in by_cap:
            continue
        key = (hit.path, hit.line)
        if key in seen_ev[hit.capability]:
            continue
        seen_ev[hit.capability].add(key)
        if len(by_cap[hit.capability]) < 20:
            by_cap[hit.capability].append(hit.to_dict())

    declared: set[str] = set()
    has_fm = False
    fm_end_line = 1
    if skill_md_text is not None:
        declared, has_fm, fm_end_line = parse_declared_capabilities(skill_md_text)

    findings: list[Finding] = []
    capabilities_out: dict[str, Any] = {}
    undeclared_high_risk: list[str] = []

    for cap in CAPABILITY_KEYS:
        detected = len(by_cap[cap]) > 0
        is_declared = cap in declared
        is_undeclared = detected and (skill_md_text is not None) and (not is_declared)
        capabilities_out[cap] = {
            "detected": detected,
            "declared": is_declared,
            "undeclared": is_undeclared,
            "evidence_count": len(by_cap[cap]),
            "evidence": by_cap[cap],
        }
        if is_undeclared and cap in HIGH_RISK_CAPABILITIES:
            undeclared_high_risk.append(cap)

    if undeclared_high_risk and skill_md_path:
        for cap in undeclared_high_risk:
            fix: SarifFix | None = None
            if has_fm and skill_md_text is not None:
                lines = skill_md_text.splitlines()
                close_idx = fm_end_line
                if 1 <= close_idx <= len(lines) and lines[close_idx - 1].strip() == "---":
                    fix = SarifFix(
                        description=f"Declare '{cap}' capability in SKILL.md frontmatter.",
                        start_line=close_idx,
                        end_line=close_idx,
                        start_column=1,
                        end_column=4,
                        inserted_text=f"capabilities: [{cap}]\n---",
                        uri=skill_md_path,
                    )
            ev = by_cap[cap][0]
            findings.append(
                make_finding(
                    "SKL035",
                    f"Undeclared high-risk capability '{cap}' detected in {ev['path']}:{ev['line']} (not declared in SKILL.md).",
                    skill_md_path,
                    line=1,
                    resource=cap,
                    fix=fix,
                )
            )

    manifest: dict[str, Any] = {
        "skill_md": skill_md_path,
        "declared": sorted(declared),
        "detected": [cap for cap in CAPABILITY_KEYS if capabilities_out[cap]["detected"]],
        "undeclared_high_risk": undeclared_high_risk,
        "capabilities": capabilities_out,
    }
    return manifest, findings


def extract_referenced_files(skill_text: str) -> list[tuple[int, str]]:
    """Extract local relative file paths referenced in SKILL.md with 1-based line numbers."""
    refs: list[tuple[int, str]] = []
    seen: set[str] = set()
    in_fence = False
    fence = _BT * 3

    for line_no, line in enumerate(skill_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(fence):
            in_fence = not in_fence
            continue
        if in_fence:
            continue

        candidates: list[str] = []
        for m in _MD_LINK_RE.finditer(line):
            candidates.append(m.group(1))
        for m in _INLINE_PATH_RE.finditer(line):
            candidates.append(m.group(1))

        for raw in candidates:
            target = raw.split("#", 1)[0].split("?", 1)[0].strip()
            if not target:
                continue
            low = target.lower()
            if low.startswith(("http://", "https://", "mailto:", "ftp://", "data:", "/")):
                continue
            if target.startswith("./"):
                target = target[2:]
            if not target or target in seen:
                continue
            if target.startswith("path/to/") or "<" in target or ">" in target:
                continue
            seen.add(target)
            refs.append((line_no, target))
    return refs


def check_referenced_file_integrity(skill_dir: Path, skill_md_path: Path, skill_text: str) -> list[Finding]:
    """Verify SKILL.md local references exist (SKL036) and flag unreferenced/hidden scripts (SKL037)."""
    findings: list[Finding] = []
    refs = extract_referenced_files(skill_text)
    referenced_resolved: set[Path] = set()
    referenced_rel_names: set[str] = set()

    for line_no, rel in refs:
        target = (skill_dir / rel).resolve()
        referenced_rel_names.add(rel.replace("\\", "/").lstrip("./"))
        referenced_rel_names.add(Path(rel).name)
        if not target.exists():
            findings.append(
                make_finding(
                    "SKL036",
                    f"Referenced local file '{rel}' in SKILL.md does not exist.",
                    str(skill_md_path),
                    line=line_no,
                    resource=rel,
                )
            )
        else:
            referenced_resolved.add(target)

    is_project_repo = (skill_dir / "pyproject.toml").exists() or (skill_dir / "setup.py").exists()
    for child in sorted(skill_dir.rglob("*")):
        if not child.is_file():
            continue
        rel_parts = child.relative_to(skill_dir).parts
        if any(part in _SKIP_INTEGRITY_DIRS for part in rel_parts):
            continue
        if is_project_repo and rel_parts and rel_parts[0] in ("src", "lib"):
            continue
        if child.suffix.lower() not in SCRIPT_EXTENSIONS:
            continue

        rel_posix = child.relative_to(skill_dir).as_posix()
        is_hidden = any(part.startswith(".") for part in rel_parts)
        resolved = child.resolve()
        is_referenced = (
            resolved in referenced_resolved
            or rel_posix in referenced_rel_names
            or child.name in referenced_rel_names
            or rel_posix in skill_text
            or child.name in skill_text
        )

        if is_hidden:
            findings.append(
                make_finding(
                    "SKL037",
                    f"Hidden executable script '{rel_posix}' found in skill directory.",
                    str(child),
                    line=1,
                    resource=rel_posix,
                )
            )
        elif not is_referenced:
            findings.append(
                make_finding(
                    "SKL037",
                    f"Bundled script '{rel_posix}' is not referenced in SKILL.md.",
                    str(child),
                    line=1,
                    resource=rel_posix,
                )
            )

    return findings
