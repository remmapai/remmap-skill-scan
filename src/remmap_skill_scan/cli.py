"""Command-line interface for remmap-skill-scan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import scan_paths
from .mcp_server import serve as serve_mcp
from .report import render, verdict_exceeds_threshold
from .rules import RULES, Finding, exceeds_threshold
from .suppress import load_baseline, write_baseline


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="remmap-skill-scan",
        description="Offline, zero-dependency static security scanner for AI agent skills, instruction files, manifests, archives, and MCP configs.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Scan agent skills, instruction files, manifests, .zip archives, or MCP configs.")
    p_scan.add_argument("paths", nargs="+", help="File(s), .zip archive(s), or directory path(s) to scan.")
    p_scan.add_argument(
        "--kind",
        choices=("auto", "skill", "instructions", "manifest", "mcp", "python", "shell", "javascript"),
        default="auto",
        help="Artifact type (default: auto).",
    )
    p_scan.add_argument(
        "--format",
        dest="fmt",
        choices=("text", "json", "markdown", "md", "sarif", "asff"),
        default="text",
        help="Output format (default: text).",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none"),
        default="error",
        help="Exit 2 if any finding is at or above this severity (default: error).",
    )
    p_scan.add_argument(
        "--fail-on-verdict",
        choices=("none", "caution", "do-not-install", "do not install"),
        default="none",
        help="Exit 2 if the overall verdict meets or exceeds this threshold (default: none).",
    )
    p_scan.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Exit 2 if the 0-100 risk score is below this integer threshold.",
    )
    p_scan.add_argument(
        "--check-osv",
        action="store_true",
        help="Opt-in online check: query https://api.osv.dev/v1/querybatch for pinned dependencies in requirements.txt, pyproject.toml, and package.json.",
    )
    p_scan.add_argument("--aws-account-id", default="000000000000", help="AWS account ID for --format asff (default: 000000000000).")
    p_scan.add_argument("--aws-region", default="us-east-1", help="AWS region for --format asff (default: us-east-1).")
    p_scan.add_argument("--output", "-o", help="Write report to a file instead of stdout.")
    p_scan.add_argument("--baseline", help="JSON baseline (a previous JSON report or baseline file); matching findings are omitted.")
    p_scan.add_argument("--write-baseline", metavar="FILE", help="Write current findings to FILE as a baseline and exit 0.")
    p_scan.add_argument(
        "--no-inline-suppressions",
        action="store_true",
        help="Do not honor 'remmap-skill-scan:ignore' comments in scanned files.",
    )
    p_scan.add_argument(
        "--changed-since",
        metavar="GIT_REF",
        default=None,
        help="PR diff mode: only scan files added, copied, modified, or renamed relative to GIT_REF.",
    )
    p_scan.add_argument(
        "--manifest",
        action="store_true",
        help="Display the synthesized skill capability manifest (or output only the manifest when used with --format json).",
    )

    p_rules = sub.add_parser("list-rules", help="List all built-in security rules.")
    p_rules.add_argument("--format", dest="fmt", choices=("text", "json"), default="text")

    sub.add_parser("mcp-server", help="Start the offline read-only stdio MCP server.")
    return p


def _cmd_list_rules(fmt: str) -> int:
    if fmt == "json":
        sys.stdout.write(json.dumps(RULES, indent=2, sort_keys=True) + "\n")
        return 0
    for rid, meta in RULES.items():
        sys.stdout.write(f"{rid:<7s} {meta['severity'].upper():<7s} [{meta['category']:<12s}] {meta['title']}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-rules":
        return _cmd_list_rules(args.fmt)

    if args.command == "mcp-server":
        return serve_mcp()

    if args.command == "scan":
        try:
            baseline = load_baseline(args.baseline) if args.baseline else None
            rep = scan_paths(
                args.paths,
                kind=args.kind,
                baseline=baseline,
                inline_suppressions=not args.no_inline_suppressions,
                check_osv=args.check_osv,
                changed_since=args.changed_since,
            )
            if args.write_baseline:
                write_baseline(
                    args.write_baseline,
                    [
                        Finding(
                            rule_id=f["rule_id"],
                            severity=f["severity"],
                            message=f["message"],
                            path=f["path"],
                            line=f.get("line"),
                        )
                        for f in rep["findings"]
                    ],
                )
                sys.stdout.write(f"wrote baseline with {len(rep['findings'])} finding(s) to {args.write_baseline}\n")
                return 0
        except FileNotFoundError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        except Exception as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1

        out_text = render(
            rep,
            args.fmt,
            aws_account_id=args.aws_account_id,
            aws_region=args.aws_region,
            show_manifest=args.manifest,
        )
        if args.output:
            Path(args.output).write_text(out_text, encoding="utf-8")
        else:
            sys.stdout.write(out_text)

        findings = [
            Finding(
                rule_id=f["rule_id"],
                severity=f["severity"],
                message=f["message"],
                path=f["path"],
                line=f.get("line"),
                resource=f.get("resource"),
                remediation=f.get("remediation"),
            )
            for f in rep["findings"]
        ]
        if exceeds_threshold(findings, args.fail_on):
            return 2
        if verdict_exceeds_threshold(rep["verdict"], args.fail_on_verdict):
            return 2
        if args.min_score is not None and rep["score"] < args.min_score:
            return 2
        return 0

    parser.print_help()
    return 1
