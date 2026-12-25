"""Inline suppression comments and baseline support for remmap-skill-scan."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .rules import RULES, Finding, make_finding

# remmap-skill-scan:ignore            -> suppress every rule on this line
# remmap-skill-scan:ignore SKL007     -> suppress SKL007 on this line
# remmap-skill-scan:ignore-next-line SKL006,SKL007
# remmap-skill-scan:ignore-file SKL019
_DIRECTIVE_RE = re.compile(
    r"remmap-skill-scan:(ignore-next-line|ignore-file|ignore)(?![\w-])[ \t]*((?:SKL\d{3})(?:[ \t]*,[ \t]*SKL\d{3})*)?",
    re.IGNORECASE,
)

_BASELINE_SCHEMA = "remmap-skill-scan-baseline/1"


class Suppression:
    def __init__(self) -> None:
        self.file_rules: set[str] | None = None  # None = no file-wide suppression; empty set = all rules
        self.line_rules: dict[int, set[str]] = {}
        self.unknown: list[tuple[int, str]] = []
        self.used: set[tuple[int, str]] = set()

    def add_line(self, line: int, rules: set[str]) -> None:
        if line in self.line_rules:
            existing = self.line_rules[line]
            self.line_rules[line] = set() if (not existing or not rules) else existing | rules
        else:
            self.line_rules[line] = set(rules)

    def suppresses(self, f: Finding) -> bool:
        if self.file_rules is not None and (not self.file_rules or f.rule_id in self.file_rules):
            return True
        if f.line is None:
            return False
        rules = self.line_rules.get(f.line)
        if rules is None:
            return False
        if not rules or f.rule_id in rules:
            self.used.add((f.line, f.rule_id))
            return True
        return False


def parse_suppressions(text: str) -> Suppression:
    sup = Suppression()
    for lno, line in enumerate(text.splitlines(), start=1):
        for m in _DIRECTIVE_RE.finditer(line):
            kind = m.group(1).lower()
            rules = {r.strip().upper() for r in (m.group(2) or "").split(",") if r.strip()}
            for r in sorted(rules):
                if r not in RULES:
                    sup.unknown.append((lno, r))
            rules = {r for r in rules if r in RULES} if rules else rules
            if kind == "ignore-file":
                if sup.file_rules is None:
                    sup.file_rules = set(rules)
                elif sup.file_rules and rules:
                    sup.file_rules |= rules
                else:
                    sup.file_rules = set()
            elif kind == "ignore-next-line":
                sup.add_line(lno + 1, rules)
            else:
                sup.add_line(lno, rules)
    return sup


def apply_suppressions(text: str, path: str, findings: list[Finding]) -> tuple[list[Finding], int]:
    """Return (kept findings, suppressed count). Unknown rule ids in directives are reported as SKL000."""
    sup = parse_suppressions(text)
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if f.rule_id != "SKL000" and sup.suppresses(f):
            suppressed += 1
        else:
            kept.append(f)
    for lno, rid in sup.unknown:
        kept.append(make_finding("SKL000", f"Suppression directive references unknown rule id {rid}.", path, line=lno))
    return kept, suppressed


def _norm_path(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def fingerprint(rule_id: str, path: str, message: str) -> str:
    return f"{rule_id}|{_norm_path(path)}|{message}"


def load_baseline(path: str) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = data.get("findings", []) if isinstance(data, dict) else data
    out: set[str] = set()
    if not isinstance(entries, list):
        raise ValueError("baseline must be a JSON report or a list of findings")
    for e in entries:
        if isinstance(e, dict) and "rule_id" in e:
            out.add(fingerprint(str(e["rule_id"]), str(e.get("path", "")), str(e.get("message", ""))))
        elif isinstance(e, str):
            out.add(e)
    return out


def apply_baseline(findings: list[Finding], baseline: set[str]) -> tuple[list[Finding], int]:
    kept = []
    removed = 0
    for f in findings:
        fp = fingerprint(f.rule_id, f.path, f.message)
        # Also allow baselines recorded with a different path prefix (absolute vs relative).
        if fp in baseline or any(
            b.split("|", 2)[0] == f.rule_id
            and len(b.split("|", 2)) == 3
            and b.split("|", 2)[2] == f.message
            and (_norm_path(f.path).endswith("/" + b.split("|", 2)[1]) or b.split("|", 2)[1].endswith("/" + _norm_path(f.path)))
            for b in baseline
        ):
            removed += 1
        else:
            kept.append(f)
    return kept, removed


def write_baseline(path: str, findings: list[Finding]) -> None:
    payload = {
        "schema": _BASELINE_SCHEMA,
        "findings": [
            {"rule_id": f.rule_id, "path": _norm_path(f.path), "message": f.message}
            for f in sorted(findings, key=lambda x: (x.path, x.rule_id, x.message))
        ],
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
