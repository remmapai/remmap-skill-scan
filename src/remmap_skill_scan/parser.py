"""Zero-dependency JSON, YAML frontmatter, and simple YAML parser with line tracking."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any


class ParseError(ValueError):
    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.line = line


@dataclass
class FrontmatterResult:
    present: bool
    data: dict[str, Any]
    key_lines: dict[str, int]
    body: str
    body_start_line: int


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"') and len(s) >= 2) or (
        s.startswith("'") and s.endswith("'") and len(s) >= 2
    ):
        quote = s[0]
        inner = s[1:-1]
        if quote == '"':
            return inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner.replace("''", "'")
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?[0-9]+", s):
        try:
            return int(s)
        except ValueError:
            return s
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", s):
        try:
            return float(s)
        except ValueError:
            return s
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_inline(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_scalar(k))] = _parse_scalar(v)
        return out
    return s


def _split_inline(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    depth = 0
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
        elif ch in ("[", "{"):
            depth += 1
            buf.append(ch)
        elif ch in ("]", "}"):
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _strip_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def parse_simple_yaml(
    text: str, *, line_offset: int = 0
) -> tuple[dict[str, Any], dict[str, int]]:
    """Parse a clean subset of YAML (mappings, nested mappings, lists, scalars)."""
    raw_lines = text.splitlines()
    entries: list[tuple[int, int, str]] = []
    for idx, raw in enumerate(raw_lines, start=1 + line_offset):
        stripped = _strip_comment(raw)
        if not stripped.strip():
            continue
        ws_len = len(stripped) - len(stripped.lstrip(" \t"))
        if "\t" in stripped[:ws_len]:
            raise ParseError("Tabs are not allowed for YAML indentation", line=idx)
        indent = ws_len
        entries.append((idx, indent, stripped.lstrip(" ")))

    key_lines: dict[str, int] = {}

    def parse_block(pos: int, min_indent: int, prefix: str) -> tuple[Any, int]:
        if pos >= len(entries):
            return {}, pos
        _, first_indent, first_content = entries[pos]
        if first_content.startswith("- ") or first_content == "-":
            arr: list[Any] = []
            while pos < len(entries):
                lno, ind, content = entries[pos]
                if ind < min_indent or ind != first_indent:
                    break
                if not (content.startswith("- ") or content == "-"):
                    break
                rest = content[2:].strip() if content.startswith("- ") else ""
                pos += 1
                if not rest:
                    if pos < len(entries) and entries[pos][1] > ind:
                        child, pos = parse_block(pos, entries[pos][1], prefix)
                        arr.append(child)
                    else:
                        arr.append(None)
                elif ":" in rest and not (rest.startswith('"') or rest.startswith("'")):
                    k, v = rest.split(":", 1)
                    item_dict: dict[str, Any] = {k.strip(): _parse_scalar(v) if v.strip() else None}
                    if pos < len(entries) and entries[pos][1] > ind:
                        extra, pos = parse_block(pos, entries[pos][1], prefix)
                        if isinstance(extra, dict):
                            item_dict.update(extra)
                    arr.append(item_dict)
                else:
                    arr.append(_parse_scalar(rest))
            return arr, pos

        mapping: dict[str, Any] = {}
        while pos < len(entries):
            lno, ind, content = entries[pos]
            if ind < min_indent:
                break
            if ind > first_indent:
                raise ParseError(f"Unexpected indentation at line {lno}", line=lno)
            if ":" not in content:
                raise ParseError(f"Expected 'key: value' mapping entry at line {lno}", line=lno)
            k_raw, v_raw = content.split(":", 1)
            key = str(_parse_scalar(k_raw.strip()))
            if not key:
                raise ParseError(f"Empty YAML key at line {lno}", line=lno)
            full_key = f"{prefix}.{key}" if prefix else key
            key_lines[full_key] = lno
            val_str = v_raw.strip()
            pos += 1
            if val_str in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                raw_idx = lno - line_offset
                base_indent = ind
                while raw_idx < len(raw_lines):
                    rl = raw_lines[raw_idx]
                    if rl.strip() == "":
                        block_lines.append("")
                        raw_idx += 1
                        continue
                    r_ind = len(rl) - len(rl.lstrip(" "))
                    if r_ind <= base_indent:
                        break
                    block_lines.append(rl[r_ind:])
                    raw_idx += 1
                while pos < len(entries) and entries[pos][0] <= raw_idx + line_offset:
                    pos += 1
                mapping[key] = ("\n" if val_str.startswith("|") else " ").join(block_lines).strip()
            elif val_str:
                mapping[key] = _parse_scalar(val_str)
            else:
                if pos < len(entries) and entries[pos][1] > ind:
                    child, pos = parse_block(pos, entries[pos][1], full_key)
                    mapping[key] = child
                else:
                    mapping[key] = None
        return mapping, pos

    if not entries:
        return {}, {}
    parsed, _ = parse_block(0, entries[0][1], "")
    if not isinstance(parsed, dict):
        raise ParseError("Top-level YAML structure must be a mapping", line=entries[0][0])
    return parsed, key_lines


def extract_frontmatter(text: str) -> FrontmatterResult:
    """Extract optional YAML frontmatter delimited by --- lines at the top of a Markdown file."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return FrontmatterResult(False, {}, {}, text, 1)
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break
    if end_idx is None:
        raise ParseError("Unterminated YAML frontmatter (missing closing '---')", line=1)
    fm_text = "\n".join(lines[1:end_idx])
    data, key_lines = parse_simple_yaml(fm_text, line_offset=1)
    body = "\n".join(lines[end_idx + 1 :])
    return FrontmatterResult(True, data, key_lines, body, end_idx + 2)


def parse_json_with_lines(text: str) -> tuple[Any, dict[str, int]]:
    """Parse JSON and compute approximate line numbers for keys."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSON: {exc.msg}", line=exc.lineno) from exc
    key_lines: dict[str, int] = {}
    for lno, raw in enumerate(text.splitlines(), start=1):
        for m in re.finditer(r'"([^"\\]+)"\s*:', raw):
            k = m.group(1)
            key_lines.setdefault(k, lno)
    return data, key_lines
