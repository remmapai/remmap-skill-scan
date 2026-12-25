"""Kind detection, directory discovery, and scan orchestration for remmap-skill-scan."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .report import build_report
from .rules import Finding, make_finding
from .scanners import scan_skill_markdown, scan_structured_file
from .suppress import apply_baseline, apply_suppressions

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
}

_INSTRUCTION_NAMES = {
    "agents.md",
    "claude.md",
    "gemini.md",
    "codex.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}

_MCP_NAMES = {
    "mcp.json",
    ".mcp.json",
    "mcp-servers.json",
    "claude_desktop_config.json",
    "mcp.yaml",
    "mcp.yml",
}

_MANIFEST_NAMES = {
    "agent.json",
    "a2a.json",
    "agent-card.json",
    "openclaw.json",
    "claw.json",
    "skill.json",
    "plugin.json",
    "manifest.json",
    "agent.yaml",
    "agent.yml",
    "skill.yaml",
    "skill.yml",
}


def detect_kind(path: str, text: str, requested: str = "auto") -> str:
    if requested != "auto":
        return requested
    p = Path(path)
    name = p.name.lower()
    parts_low = {part.lower() for part in p.parts}

    if name in _MCP_NAMES or "mcp" in name and p.suffix.lower() in (".json", ".yaml", ".yml"):
        return "mcp"
    if name in _MANIFEST_NAMES:
        if '"mcpServers"' in text or "mcpServers:" in text:
            return "mcp"
        return "manifest"
    if name == "skill.md" or name.endswith(".skill.md"):
        return "skill"
    if name in _INSTRUCTION_NAMES or name.endswith(".mdc") or name.endswith(".instructions.md"):
        return "instructions"
    if p.suffix.lower() in (".json", ".yaml", ".yml"):
        if '"mcpServers"' in text or "mcpServers:" in text:
            return "mcp"
        return "manifest"
    if p.suffix.lower() == ".md":
        if "skills" in parts_low or text.lstrip().startswith("---"):
            return "skill"
        return "instructions"
    return "instructions"


def _is_discoverable_file(p: Path) -> bool:
    name = p.name.lower()
    parts_low = {part.lower() for part in p.parts}
    if name == "skill.md" or name.endswith(".skill.md"):
        return True
    if name in _INSTRUCTION_NAMES or name.endswith(".mdc") or name.endswith(".instructions.md"):
        return True
    if name in _MCP_NAMES or name in _MANIFEST_NAMES:
        return True
    if "skills" in parts_low and p.suffix.lower() in (".md", ".json", ".yaml", ".yml"):
        return True
    return False


def collect_files(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in _SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file() and _is_discoverable_file(child):
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append(child)
        else:
            raise FileNotFoundError(f"Unsupported path type: {raw}")
    return found


def scan_text(content: str, *, path: str = "SKILL.md", kind: str = "auto") -> tuple[str, list[Finding]]:
    detected = detect_kind(path, content, requested=kind)
    if detected == "skill":
        require_fm = Path(path).name.lower() == "skill.md" or Path(path).name.lower().endswith(".skill.md") or kind == "skill"
        return detected, scan_skill_markdown(content, path, require_frontmatter=require_fm)
    if detected == "instructions":
        return detected, scan_skill_markdown(content, path, require_frontmatter=False)
    if detected in ("manifest", "mcp"):
        return detected, scan_structured_file(content, path, detected)
    return detected, scan_skill_markdown(content, path, require_frontmatter=False)


def scan_paths(
    paths: list[str],
    *,
    kind: str = "auto",
    baseline: set[str] | None = None,
    inline_suppressions: bool = True,
) -> dict[str, Any]:
    files = collect_files(paths)
    file_entries: list[dict[str, Any]] = []
    all_findings: list[Finding] = []
    suppressed_inline = 0
    for p in files:
        p_str = str(p)
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            f = make_finding("SKL000", f"Unable to read file as UTF-8: {exc}", p_str, line=1)
            all_findings.append(f)
            file_entries.append({"path": p_str, "kind": "unknown", "findings": 1})
            continue
        detected, findings = scan_text(text, path=p_str, kind=kind)
        if inline_suppressions:
            findings, n = apply_suppressions(text, p_str, findings)
            suppressed_inline += n
        all_findings.extend(findings)
        file_entries.append({"path": p_str, "kind": detected, "findings": len(findings)})
    baselined = 0
    if baseline is not None:
        all_findings, baselined = apply_baseline(all_findings, baseline)
        counts: dict[str, int] = {}
        for f in all_findings:
            counts[f.path] = counts.get(f.path, 0) + 1
        for entry in file_entries:
            entry["findings"] = counts.get(entry["path"], 0)
    rep = build_report(file_entries, all_findings, offline=True)
    rep["summary"]["suppressed_inline"] = suppressed_inline
    rep["summary"]["baselined"] = baselined
    return rep
