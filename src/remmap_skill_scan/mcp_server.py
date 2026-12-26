"""Offline read-only stdio MCP server (JSON-RPC 2.0) for remmap-skill-scan."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .engine import scan_paths, scan_text
from .suppress import apply_suppressions
from .report import build_report
from .rules import RULES

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = {"2025-03-26", "2024-11-05"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_content",
        "description": "Scan raw SKILL.md, AGENTS.md, agent manifest, or MCP config content offline and return structured security findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw file content to scan."},
                "kind": {
                    "type": "string",
                    "enum": ["auto", "skill", "instructions", "manifest", "mcp", "python", "shell", "javascript"],
                    "default": "auto",
                    "description": "Artifact kind (default: auto).",
                },
                "filename": {
                    "type": "string",
                    "default": "SKILL.md",
                    "description": "Virtual filename used for kind hints and report paths.",
                },
            },
            "required": ["content"],
        },
    },
    {
        "name": "scan_path",
        "description": "Scan a local skill, instruction file, manifest, MCP config, or repository directory offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory path to scan."},
                "kind": {
                    "type": "string",
                    "enum": ["auto", "skill", "instructions", "manifest", "mcp", "python", "shell", "javascript"],
                    "default": "auto",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": "Return all built-in agent skill and manifest security rules (SKL000-SKL037).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
        "isError": is_error,
    }


def call_tool(name: str, args: dict[str, Any]) -> tuple[Any, bool]:
    if name == "list_rules":
        return {"tool": "remmap-skill-scan", "version": __version__, "rules": RULES}, False

    if name == "scan_content":
        content = args.get("content")
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        kind = str(args.get("kind") or "auto")
        if kind not in ("auto", "skill", "instructions", "manifest", "mcp", "python", "shell", "javascript"):
            raise ValueError("kind must be one of auto, skill, instructions, manifest, mcp")
        filename = str(args.get("filename") or "SKILL.md")
        detected, findings = scan_text(content, path=filename, kind=kind)
        findings, _ = apply_suppressions(content, filename, findings)
        rep = build_report([{"path": filename, "kind": detected, "findings": len(findings)}], findings, offline=True)
        return rep, False

    if name == "scan_path":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("path must be a non-empty string")
        kind = str(args.get("kind") or "auto")
        if kind not in ("auto", "skill", "instructions", "manifest", "mcp", "python", "shell", "javascript"):
            raise ValueError("kind must be one of auto, skill, instructions, manifest, mcp")
        rep = scan_paths([path], kind=kind)
        return rep, False

    raise KeyError(f"Unknown tool: {name}")


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _result(req_id, {})
    if method == "initialize":
        client_ver = params.get("protocolVersion")
        ver = client_ver if client_ver in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return _result(
            req_id,
            {
                "protocolVersion": ver,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-skill-scan", "version": __version__},
            },
        )
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        tname = params.get("name")
        targs = params.get("arguments") or {}
        if not isinstance(tname, str) or not isinstance(targs, dict):
            return _error(req_id, -32602, "Invalid tool call arguments")
        try:
            payload, is_err = call_tool(tname, targs)
        except KeyError as exc:
            return _error(req_id, -32601, str(exc))
        except Exception as exc:
            return _result(req_id, _tool_result({"error": str(exc)}, is_error=True))
        return _result(req_id, _tool_result(payload, is_error=is_err))

    if req_id is None:
        return None
    return _error(req_id, -32601, f"Method not found: {method}")


def serve(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for raw in in_stream:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            out_stream.write(json.dumps(_error(None, -32700, "Parse error")) + "\n")
            out_stream.flush()
            continue
        if not isinstance(req, dict):
            out_stream.write(json.dumps(_error(None, -32600, "Invalid Request")) + "\n")
            out_stream.flush()
            continue
        resp = handle_request(req)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
    return 0
