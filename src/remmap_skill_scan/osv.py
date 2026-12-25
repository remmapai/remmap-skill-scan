"""Optional OSV.dev CVE lookup for declared skill/repo dependencies (stdlib only)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .rules import Finding, make_finding

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
DEPENDENCY_FILENAMES = {"requirements.txt", "pyproject.toml", "package.json"}


@dataclass(frozen=True)
class DependencySpec:
    ecosystem: str
    name: str
    version: str
    source_path: str
    line: int | None = None


_REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)")
_PYPROJECT_DEP_RE = re.compile(r'["\']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)["\']')
_SEMVER_RE = re.compile(r"^[~^=v\s]*([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)")


def parse_requirements_txt(text: str, source_path: str) -> list[DependencySpec]:
    specs: list[DependencySpec] = []
    for lno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_PIN_RE.match(line)
        if m:
            specs.append(DependencySpec("PyPI", m.group(1), m.group(2), source_path, lno))
    return specs


def parse_pyproject_toml(text: str, source_path: str) -> list[DependencySpec]:
    specs: list[DependencySpec] = []
    for lno, raw in enumerate(text.splitlines(), start=1):
        for m in _PYPROJECT_DEP_RE.finditer(raw):
            specs.append(DependencySpec("PyPI", m.group(1), m.group(2), source_path, lno))
    return specs


def parse_package_json(text: str, source_path: str) -> list[DependencySpec]:
    specs: list[DependencySpec] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return specs
    if not isinstance(data, dict):
        return specs
    lines = text.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg, ver_raw in block.items():
            if not isinstance(pkg, str) or not isinstance(ver_raw, str):
                continue
            m = _SEMVER_RE.match(ver_raw.strip())
            if not m:
                continue
            lno = next((i + 1 for i, ln in enumerate(lines) if f'"{pkg}"' in ln), None)
            specs.append(DependencySpec("npm", pkg, m.group(1), source_path, lno))
    return specs


def parse_dependency_file(filename: str, text: str, source_path: str) -> list[DependencySpec]:
    low = Path(filename).name.lower()
    if low == "requirements.txt":
        return parse_requirements_txt(text, source_path)
    if low == "pyproject.toml":
        return parse_pyproject_toml(text, source_path)
    if low == "package.json":
        return parse_package_json(text, source_path)
    return []


def _default_post_json(url: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"remmap-skill-scan/{__version__}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_osv_batch(
    specs: list[DependencySpec],
    *,
    timeout: float = 10.0,
    endpoint: str = OSV_QUERYBATCH_URL,
    http_post: Callable[[str, dict[str, Any], float], dict[str, Any]] | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Query OSV.dev /v1/querybatch for pinned dependencies and return SKL029 findings + metadata."""
    meta: dict[str, Any] = {
        "enabled": True,
        "queried": len(specs),
        "vulnerable": 0,
        "error": None,
    }
    if not specs:
        return [], meta

    poster = http_post or _default_post_json
    queries = [
        {"package": {"name": s.name, "ecosystem": s.ecosystem}, "version": s.version}
        for s in specs
    ]
    try:
        resp = poster(endpoint, {"queries": queries}, timeout)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        meta["error"] = str(exc)
        return [], meta

    results = resp.get("results") if isinstance(resp, dict) else None
    if not isinstance(results, list):
        meta["error"] = "Unexpected OSV response format"
        return [], meta

    findings: list[Finding] = []
    for spec, item in zip(specs, results):
        vulns = item.get("vulns") if isinstance(item, dict) else None
        if not isinstance(vulns, list) or not vulns:
            continue
        meta["vulnerable"] += 1
        ids = [str(v.get("id", "UNKNOWN")) for v in vulns if isinstance(v, dict)]
        shown = ", ".join(ids[:5])
        extra = f" (+{len(ids) - 5} more)" if len(ids) > 5 else ""
        findings.append(
            make_finding(
                "SKL029",
                f"Dependency {spec.ecosystem}:{spec.name}=={spec.version} has {len(ids)} known OSV vulnerability(ies): {shown}{extra}",
                spec.source_path,
                line=spec.line,
                resource=f"{spec.ecosystem}:{spec.name}=={spec.version}",
            )
        )
    return findings, meta
