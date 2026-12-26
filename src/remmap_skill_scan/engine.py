"""Kind detection, directory discovery, bounded .zip scanning, AST/script analysis, manifest synthesis, and orchestration."""

from __future__ import annotations

import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from .ast_analyzer import CapabilityHit, analyze_python_script
from .git_diff import get_changed_files
from .manifest import (
    SCRIPT_EXTENSIONS,
    check_referenced_file_integrity,
    extract_markdown_capabilities,
    synthesize_capability_manifest,
)
from .osv import DEPENDENCY_FILENAMES, DependencySpec, parse_dependency_file, query_osv_batch
from .report import build_report
from .rules import Finding, make_finding
from .scanners import scan_skill_markdown, scan_structured_file
from .script_analyzer import analyze_js_script, analyze_shell_script
from .suppress import apply_baseline, apply_suppressions

MAX_ARCHIVE_FILES = 250
MAX_ARCHIVE_ENTRY_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 20 * 1024 * 1024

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

_SHELL_EXTS = {".sh", ".bash", ".zsh"}
_JS_EXTS = {".js", ".mjs", ".cjs", ".ts"}


def detect_kind(path: str, text: str, requested: str = "auto") -> str:
    if requested != "auto":
        return requested
    p = Path(path.split("::", 1)[-1])
    name = p.name.lower()
    suffix = p.suffix.lower()
    parts_low = {part.lower() for part in p.parts}

    if suffix == ".py":
        return "python"
    if suffix in _SHELL_EXTS:
        return "shell"
    if suffix in _JS_EXTS:
        return "javascript"

    if name in _MCP_NAMES or ("mcp" in name and suffix in (".json", ".yaml", ".yml")):
        return "mcp"
    if name in _MANIFEST_NAMES:
        if '"mcpServers"' in text or "mcpServers:" in text:
            return "mcp"
        return "manifest"
    if name == "skill.md" or name.endswith(".skill.md"):
        return "skill"
    if name in _INSTRUCTION_NAMES or name.endswith(".mdc") or name.endswith(".instructions.md"):
        return "instructions"
    if suffix in (".json", ".yaml", ".yml"):
        if '"mcpServers"' in text or "mcpServers:" in text:
            return "mcp"
        return "manifest"
    if suffix == ".md":
        if "skills" in parts_low or text.lstrip().startswith("---"):
            return "skill"
        return "instructions"
    return "instructions"


def _is_discoverable_name(p: Path | PurePosixPath) -> bool:
    name = p.name.lower()
    suffix = p.suffix.lower()
    parts_low = {part.lower() for part in p.parts}
    if name == "skill.md" or name.endswith(".skill.md"):
        return True
    if name in _INSTRUCTION_NAMES or name.endswith(".mdc") or name.endswith(".instructions.md"):
        return True
    if name in _MCP_NAMES or name in _MANIFEST_NAMES:
        return True
    if "skills" in parts_low and suffix in (".md", ".json", ".yaml", ".yml", *SCRIPT_EXTENSIONS):
        return True
    return False


def _is_discoverable_file(p: Path) -> bool:
    return _is_discoverable_name(p)


def _is_unsafe_archive_member(member: str) -> bool:
    if not member or "\x00" in member:
        return True
    norm = member.replace("\\", "/")
    if norm.startswith("/"):
        return True
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        return True
    parts = [part for part in norm.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return True
    return False


def _find_skill_dirs(root: Path) -> list[Path]:
    """Return directories under root (including root) that contain a SKILL.md file."""
    dirs: list[Path] = []
    seen: set[Path] = set()
    for child in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in child.parts):
            continue
        if child.is_file() and child.name.lower() == "skill.md":
            parent = child.parent.resolve()
            if parent not in seen:
                seen.add(parent)
                dirs.append(child.parent)
    return dirs


def collect_files(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        resolved = p.resolve()
        if resolved not in seen:
            seen.add(resolved)
            found.append(p)

    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            _add(p)
        elif p.is_dir():
            skill_dirs = _find_skill_dirs(p)
            skill_dir_resolved = {d.resolve() for d in skill_dirs}

            for child in sorted(p.rglob("*")):
                if any(part in _SKIP_DIRS for part in child.parts):
                    continue
                if not child.is_file():
                    continue
                if _is_discoverable_file(child) or child.suffix.lower() == ".zip":
                    _add(child)
                    continue
                # Also discover bundled scripts (.py/.sh/.js/.ts) inside any skill directory
                if child.suffix.lower() in SCRIPT_EXTENSIONS:
                    c_res = child.resolve()
                    for sd in skill_dirs:
                        sd_res = sd.resolve()
                        if sd_res in c_res.parents:
                            is_proj = (sd / "pyproject.toml").exists() or (sd / "setup.py").exists()
                            rel_parts = child.relative_to(sd).parts
                            if is_proj and rel_parts and rel_parts[0] in ("src", "lib", "tests", "test"):
                                break
                            _add(child)
                            break
        else:
            raise FileNotFoundError(f"Unsupported path type: {raw}")
    return found


def _collect_dependency_files(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw)
        if p.is_file() and p.name.lower() in DEPENDENCY_FILENAMES:
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in _SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.name.lower() in DEPENDENCY_FILENAMES:
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append(child)
    return found


def scan_text_with_capabilities(
    content: str, *, path: str = "SKILL.md", kind: str = "auto"
) -> tuple[str, list[Finding], list[CapabilityHit]]:
    detected = detect_kind(path, content, requested=kind)
    leaf = Path(path.split("::", 1)[-1]).name.lower()

    if detected == "python":
        findings, caps = analyze_python_script(content, path)
        return detected, findings, caps
    if detected == "shell":
        findings, caps = analyze_shell_script(content, path)
        return detected, findings, caps
    if detected == "javascript":
        findings, caps = analyze_js_script(content, path)
        return detected, findings, caps
    if detected == "skill":
        require_fm = leaf == "skill.md" or leaf.endswith(".skill.md") or kind == "skill"
        findings = scan_skill_markdown(content, path, require_frontmatter=require_fm)
        caps = extract_markdown_capabilities(content, path, kind="skill")
        return detected, findings, caps
    if detected == "instructions":
        findings = scan_skill_markdown(content, path, require_frontmatter=False)
        caps = extract_markdown_capabilities(content, path, kind="instructions")
        return detected, findings, caps
    if detected in ("manifest", "mcp"):
        findings = scan_structured_file(content, path, detected)
        caps = extract_markdown_capabilities(content, path, kind=detected)
        return detected, findings, caps
    findings = scan_skill_markdown(content, path, require_frontmatter=False)
    caps = extract_markdown_capabilities(content, path, kind="instructions")
    return detected, findings, caps


def scan_text(content: str, *, path: str = "SKILL.md", kind: str = "auto") -> tuple[str, list[Finding]]:
    detected, findings, _ = scan_text_with_capabilities(content, path=path, kind=kind)
    return detected, findings


def _scan_zip_archive(
    archive_path: Path,
    *,
    kind: str,
    inline_suppressions: bool,
    check_osv: bool,
    max_archive_files: int,
    max_entry_bytes: int,
    max_total_bytes: int,
) -> tuple[list[dict[str, Any]], list[Finding], int, list[DependencySpec], dict[str, Any], list[CapabilityHit]]:
    p_str = str(archive_path)
    file_entries: list[dict[str, Any]] = []
    findings: list[Finding] = []
    dep_specs: list[DependencySpec] = []
    cap_hits: list[CapabilityHit] = []
    suppressed_inline = 0
    archive_meta: dict[str, Any] = {
        "path": p_str,
        "entries_inspected": 0,
        "files_scanned": 0,
        "total_bytes_read": 0,
        "limits_hit": [],
    }

    try:
        zf = zipfile.ZipFile(archive_path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        findings.append(make_finding("SKL000", f"Unable to open zip archive: {exc}", p_str, line=1))
        file_entries.append({"path": p_str, "kind": "archive", "findings": 1})
        return file_entries, findings, suppressed_inline, dep_specs, archive_meta, cap_hits

    with zf:
        total_read = 0
        non_dir_count = 0
        for info in zf.infolist():
            member = info.filename
            if info.is_dir() or member.endswith("/"):
                continue

            if _is_unsafe_archive_member(member):
                findings.append(
                    make_finding(
                        "SKL027",
                        f"Unsafe archive entry path detected (possible zip-slip traversal): {member}",
                        f"{p_str}::{member}",
                        line=1,
                        resource=member,
                    )
                )
                continue

            non_dir_count += 1
            if non_dir_count > max_archive_files:
                reason = f"file count limit ({max_archive_files}) exceeded"
                if reason not in archive_meta["limits_hit"]:
                    archive_meta["limits_hit"].append(reason)
                    findings.append(
                        make_finding("SKL028", f"Archive scan stopped early: {reason}", p_str, line=1)
                    )
                break

            member_posix = PurePosixPath(member.replace("\\", "/"))
            if any(part in _SKIP_DIRS for part in member_posix.parts):
                continue

            is_dep = check_osv and member_posix.name.lower() in DEPENDENCY_FILENAMES
            is_script = member_posix.suffix.lower() in SCRIPT_EXTENSIONS
            is_target = _is_discoverable_name(member_posix) or is_script
            if not is_target and not is_dep:
                continue

            archive_meta["entries_inspected"] += 1
            virtual_path = f"{p_str}::{member}"

            if info.file_size > max_entry_bytes:
                reason = f"entry size limit ({max_entry_bytes} bytes) exceeded for {member}"
                archive_meta["limits_hit"].append(reason)
                findings.append(
                    make_finding("SKL028", f"Skipped archive entry: {reason}", virtual_path, line=1)
                )
                continue

            remaining = max_total_bytes - total_read
            if remaining <= 0:
                reason = f"total uncompressed byte limit ({max_total_bytes} bytes) exceeded"
                if reason not in archive_meta["limits_hit"]:
                    archive_meta["limits_hit"].append(reason)
                    findings.append(
                        make_finding("SKL028", f"Archive scan stopped early: {reason}", p_str, line=1)
                    )
                break

            read_cap = min(max_entry_bytes, remaining) + 1
            try:
                with zf.open(info, "r") as stream:
                    raw_bytes = stream.read(read_cap)
            except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                findings.append(
                    make_finding("SKL000", f"Unable to read archive entry: {exc}", virtual_path, line=1)
                )
                continue

            if len(raw_bytes) > min(max_entry_bytes, remaining):
                reason = f"decompressed stream exceeded safety limit while reading {member}"
                archive_meta["limits_hit"].append(reason)
                findings.append(
                    make_finding("SKL028", f"Skipped archive entry: {reason}", virtual_path, line=1)
                )
                continue

            total_read += len(raw_bytes)
            archive_meta["total_bytes_read"] = total_read

            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                findings.append(
                    make_finding("SKL000", f"Unable to decode archive entry as UTF-8: {exc}", virtual_path, line=1)
                )
                file_entries.append({"path": virtual_path, "kind": "unknown", "findings": 1})
                continue

            if is_dep:
                dep_specs.extend(parse_dependency_file(member_posix.name, text, virtual_path))

            if is_target:
                detected, member_findings, member_caps = scan_text_with_capabilities(
                    text, path=virtual_path, kind=kind
                )
                cap_hits.extend(member_caps)
                if inline_suppressions:
                    member_findings, n = apply_suppressions(text, virtual_path, member_findings)
                    suppressed_inline += n
                findings.extend(member_findings)
                file_entries.append({"path": virtual_path, "kind": detected, "findings": len(member_findings)})
                archive_meta["files_scanned"] += 1

    return file_entries, findings, suppressed_inline, dep_specs, archive_meta, cap_hits


def scan_paths(
    paths: list[str],
    *,
    kind: str = "auto",
    baseline: set[str] | None = None,
    inline_suppressions: bool = True,
    check_osv: bool = False,
    osv_http_post: Callable[[str, dict[str, Any], float], dict[str, Any]] | None = None,
    changed_since: str | None = None,
    max_archive_files: int = MAX_ARCHIVE_FILES,
    max_entry_bytes: int = MAX_ARCHIVE_ENTRY_BYTES,
    max_total_bytes: int = MAX_ARCHIVE_TOTAL_BYTES,
) -> dict[str, Any]:
    files = collect_files(paths)
    changed_meta: dict[str, Any] | None = None

    if changed_since:
        first_p = Path(paths[0]).resolve()
        cwd = first_p if first_p.is_dir() else first_p.parent
        changed_set = get_changed_files(changed_since, cwd=cwd)
        before_count = len(files)
        files = [f for f in files if f.resolve() in changed_set]
        changed_meta = {
            "ref": changed_since,
            "total_discovered": before_count,
            "changed_scanned": len(files),
        }

    file_entries: list[dict[str, Any]] = []
    all_findings: list[Finding] = []
    all_caps: list[CapabilityHit] = []
    caps_by_path: dict[Path, list[CapabilityHit]] = {}
    skill_md_texts: dict[Path, str] = {}
    archives: list[dict[str, Any]] = []
    dep_specs: list[DependencySpec] = []
    suppressed_inline = 0

    for p in files:
        p_str = str(p)
        if p.suffix.lower() == ".zip":
            a_entries, a_findings, a_sup, a_deps, a_meta, a_caps = _scan_zip_archive(
                p,
                kind=kind,
                inline_suppressions=inline_suppressions,
                check_osv=check_osv,
                max_archive_files=max_archive_files,
                max_entry_bytes=max_entry_bytes,
                max_total_bytes=max_total_bytes,
            )
            file_entries.extend(a_entries)
            all_findings.extend(a_findings)
            all_caps.extend(a_caps)
            suppressed_inline += a_sup
            dep_specs.extend(a_deps)
            archives.append(a_meta)
            continue

        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            f = make_finding("SKL000", f"Unable to read file as UTF-8: {exc}", p_str, line=1)
            all_findings.append(f)
            file_entries.append({"path": p_str, "kind": "unknown", "findings": 1})
            continue

        detected, findings, caps = scan_text_with_capabilities(text, path=p_str, kind=kind)
        all_caps.extend(caps)
        caps_by_path[p.resolve()] = caps
        if p.name.lower() == "skill.md" or p.name.lower().endswith(".skill.md"):
            skill_md_texts[p] = text

        if inline_suppressions:
            findings, n = apply_suppressions(text, p_str, findings)
            suppressed_inline += n
        all_findings.extend(findings)
        file_entries.append({"path": p_str, "kind": detected, "findings": len(findings)})

    # Skill directory manifest diff & referenced file integrity (skip when filtering single files via --changed-since unless SKILL.md is in scope)
    skill_manifests: list[dict[str, Any]] = []
    audited_skill_dirs: set[Path] = set()
    for raw in paths:
        rp = Path(raw)
        if not rp.is_dir():
            continue
        for sd in _find_skill_dirs(rp):
            sd_res = sd.resolve()
            if sd_res in audited_skill_dirs:
                continue
            audited_skill_dirs.add(sd_res)
            skill_md_path = next((c for c in sd.iterdir() if c.is_file() and c.name.lower() == "skill.md"), None)
            if skill_md_path is None:
                continue
            if changed_since and skill_md_path.resolve() not in {f.resolve() for f in files}:
                continue
            try:
                sm_text = skill_md_texts.get(skill_md_path) or skill_md_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            # Gather capabilities from all scanned files belonging to this skill directory
            dir_caps: list[CapabilityHit] = []
            for f_res, f_caps in caps_by_path.items():
                if f_res == skill_md_path.resolve() or sd_res in f_res.parents:
                    dir_caps.extend(f_caps)

            sm_manifest, sm_findings = synthesize_capability_manifest(
                dir_caps,
                skill_md_path=str(skill_md_path),
                skill_md_text=sm_text,
            )
            skill_manifests.append(sm_manifest)
            if inline_suppressions:
                sm_findings, n = apply_suppressions(sm_text, str(skill_md_path), sm_findings)
                suppressed_inline += n
            all_findings.extend(sm_findings)

            integrity_findings = check_referenced_file_integrity(sd, skill_md_path, sm_text)
            if inline_suppressions:
                integrity_findings, n = apply_suppressions(sm_text, str(skill_md_path), integrity_findings)
                suppressed_inline += n
            all_findings.extend(integrity_findings)

    # Synthesize top-level capability manifest for JSON output & --manifest
    if len(skill_manifests) == 1:
        top_manifest = skill_manifests[0]
    else:
        single_sm_path: str | None = None
        single_sm_text: str | None = None
        if len(skill_md_texts) == 1 and len(paths) == 1 and Path(paths[0]).is_file():
            single_sm_p, single_sm_text = next(iter(skill_md_texts.items()))
            single_sm_path = str(single_sm_p)
        top_manifest, _ = synthesize_capability_manifest(
            all_caps,
            skill_md_path=single_sm_path,
            skill_md_text=single_sm_text,
        )

    osv_meta: dict[str, Any] = {"enabled": False, "queried": 0, "vulnerable": 0, "error": None}
    if check_osv:
        for dep_path in _collect_dependency_files(paths):
            try:
                dep_text = dep_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            dep_specs.extend(parse_dependency_file(dep_path.name, dep_text, str(dep_path)))
        osv_findings, osv_meta = query_osv_batch(dep_specs, http_post=osv_http_post)
        all_findings.extend(osv_findings)

    baselined = 0
    if baseline is not None:
        all_findings, baselined = apply_baseline(all_findings, baseline)

    # Recompute per-file finding counts accurately after manifest/integrity/baseline
    counts: dict[str, int] = {}
    for f in all_findings:
        counts[f.path] = counts.get(f.path, 0) + 1
    for entry in file_entries:
        entry["findings"] = counts.get(entry["path"], 0)

    rep = build_report(file_entries, all_findings, offline=not check_osv)
    rep["summary"]["suppressed_inline"] = suppressed_inline
    rep["summary"]["baselined"] = baselined
    rep["summary"]["archives"] = len(archives)
    rep["summary"]["archive_limits_hit"] = sum(len(a["limits_hit"]) for a in archives)
    rep["capability_manifest"] = top_manifest
    if len(skill_manifests) > 1:
        rep["skill_manifests"] = skill_manifests
    if changed_meta is not None:
        rep["changed_since"] = changed_meta
    if archives:
        rep["archives"] = archives
    if check_osv:
        rep["osv"] = osv_meta
    return rep
