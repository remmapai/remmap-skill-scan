"""Render scan reports as text, JSON, Markdown, SARIF 2.1.0, or AWS Security Finding Format (ASFF)."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from collections import Counter
from typing import Any

from . import __version__
from .rules import RULES, SEVERITIES, Finding, sort_findings

INFO_URI = "https://github.com/remmapai/remmap-skill-scan"
_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}
_ASFF_SEVERITY = {
    "error": ("HIGH", 70),
    "warning": ("MEDIUM", 40),
    "info": ("LOW", 20),
}
_VERDICT_RANK = {
    "safe": 0,
    "caution": 1,
    "do not install": 2,
    "do-not-install": 2,
}
_BT = chr(96)


def compute_score_and_verdict(findings: list[Finding]) -> tuple[int, str]:
    """Return a deterministic 0-100 safety score (100 = cleanest) and plain verdict."""
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    infos = sum(1 for f in findings if f.severity == "info")
    score = max(0, 100 - (25 * errors) - (10 * warnings) - (3 * infos))
    if score < 50 or errors >= 2:
        verdict = "do not install"
    elif score < 80 or errors >= 1:
        verdict = "caution"
    else:
        verdict = "safe"
    return score, verdict


def verdict_exceeds_threshold(verdict: str, fail_on_verdict: str) -> bool:
    if not fail_on_verdict or fail_on_verdict == "none":
        return False
    return _VERDICT_RANK.get(verdict.lower(), 0) >= _VERDICT_RANK.get(fail_on_verdict.lower(), 99)


def build_report(
    files: list[dict[str, Any]],
    findings: list[Finding],
    *,
    offline: bool = True,
) -> dict[str, Any]:
    sorted_findings = sort_findings(findings)
    sev = Counter(f.severity for f in sorted_findings)
    by_rule = Counter(f.rule_id for f in sorted_findings)
    score, verdict = compute_score_and_verdict(sorted_findings)
    summary: dict[str, Any] = {"files": len(files)}
    for s in SEVERITIES:
        summary[s] = sev.get(s, 0)
    summary["findings"] = len(sorted_findings)
    summary["score"] = score
    summary["verdict"] = verdict
    return {
        "tool": "remmap-skill-scan",
        "version": __version__,
        "offline": offline,
        "score": score,
        "verdict": verdict,
        "summary": summary,
        "by_rule": dict(sorted(by_rule.items())),
        "files": files,
        "findings": [f.to_dict() for f in sorted_findings],
    }


def render_text(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    mode = "offline" if rep.get("offline", True) else "online+osv"
    lines = [
        f"remmap-skill-scan {rep['version']} ({mode}): "
        f"score={rep['score']}/100, verdict={rep['verdict']}, "
        f"files={s['files']}, findings={s['findings']}, "
        f"error={s['error']}, warning={s['warning']}, info={s['info']}"
    ]
    sup = s.get("suppressed_inline", 0)
    base = s.get("baselined", 0)
    if sup or base:
        lines.append(f"  suppressed: inline={sup}, baseline={base}")
    if rep.get("archives"):
        for arch in rep["archives"]:
            lim = f", limits_hit={len(arch['limits_hit'])}" if arch["limits_hit"] else ""
            lines.append(f"  archive: {arch['path']} (files_scanned={arch['files_scanned']}{lim})")
    if rep.get("changed_since"):
        cs = rep["changed_since"]
        lines.append(f"  changed-since: ref={cs['ref']}, scanned={cs['changed_scanned']}/{cs['total_discovered']}")
    if rep.get("osv"):
        osv = rep["osv"]
        err = f", error={osv['error']}" if osv.get("error") else ""
        lines.append(f"  osv: queried={osv['queried']}, vulnerable={osv['vulnerable']}{err}")
    for f in rep["files"]:
        lines.append(f"  {f['path']}: kind={f.get('kind', 'unknown')}, findings={f.get('findings', 0)}")
    for f in rep["findings"]:
        loc = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
        lines.append(f"{loc}: {f['severity'].upper():<7s} {f['rule_id']} {f['message']}")
    return "\n".join(lines) + "\n"


def render_markdown(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    mode = "offline" if rep.get("offline", True) else "online + OSV.dev"
    lines = [
        f"# remmap-skill-scan Report (v{rep['version']})",
        "",
        f"- **Risk Score:** {_BT}{rep['score']}/100{_BT}",
        f"- **Verdict:** **{rep['verdict']}**",
        f"- **Mode:** {mode}",
        f"- **Files scanned:** {s['files']}",
        f"- **Findings:** {s['findings']} ({s['error']} error, {s['warning']} warning, {s['info']} info)",
        "",
    ]
    if not rep["findings"]:
        lines.append("No security findings detected.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | Location | Message |")
    lines.append("|---|---|---|---|")
    for f in rep["findings"]:
        loc = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
        msg = f["message"].replace("|", "\\|")
        lines.append(f"| **{f['severity'].upper()}** | {_BT}{f['rule_id']}{_BT} | {_BT}{loc}{_BT} | {msg} |")
    return "\n".join(lines) + "\n"


def to_sarif(rep: dict[str, Any]) -> dict[str, Any]:
    rules = []
    for rid, meta in RULES.items():
        clean_name = "".join(ch for ch in meta["title"].title() if ch.isalnum())
        rules.append(
            {
                "id": rid,
                "name": clean_name or rid,
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["help"]},
                "help": {"text": meta["help"]},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(meta["severity"], "warning")},
            }
        )
    index = {rid: i for i, rid in enumerate(RULES)}
    results = []
    for f in rep["findings"]:
        phys: dict[str, Any] = {"artifactLocation": {"uri": f["path"] or "."}}
        if f.get("line"):
            phys["region"] = {"startLine": f["line"]}
        res_item: dict[str, Any] = {
            "ruleId": f["rule_id"],
            "ruleIndex": index.get(f["rule_id"], 0),
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": phys}],
        }
        fix_obj = f.get("fix")
        if isinstance(fix_obj, dict):
            region: dict[str, Any] = {
                "startLine": fix_obj["start_line"],
                "endLine": fix_obj["end_line"],
            }
            if fix_obj.get("start_column") is not None:
                region["startColumn"] = fix_obj["start_column"]
            if fix_obj.get("end_column") is not None:
                region["endColumn"] = fix_obj["end_column"]
            res_item["fixes"] = [
                {
                    "description": {"text": fix_obj["description"]},
                    "artifactChanges": [
                        {
                            "artifactLocation": {"uri": fix_obj.get("uri") or f["path"] or "."},
                            "replacements": [
                                {
                                    "deletedRegion": region,
                                    "insertedContent": {"text": fix_obj["inserted_text"]},
                                }
                            ],
                        }
                    ],
                }
            ]
        results.append(res_item)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-skill-scan",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
                "properties": {
                    "score": rep["score"],
                    "verdict": rep["verdict"],
                    "offline": rep.get("offline", True),
                },
            }
        ],
    }


def to_asff(
    rep: dict[str, Any],
    *,
    aws_account_id: str = "000000000000",
    aws_region: str = "us-east-1",
) -> dict[str, Any]:
    """Convert report findings to AWS Security Finding Format (ASFF 2018-10-08)."""
    now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    product_arn = f"arn:aws:securityhub:{aws_region}:{aws_account_id}:product/{aws_account_id}/default"
    asff_findings: list[dict[str, Any]] = []
    for f in rep["findings"]:
        rule_id = f["rule_id"]
        meta = RULES.get(rule_id, {})
        label, normalized = _ASFF_SEVERITY.get(f["severity"], ("MEDIUM", 40))
        loc = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
        digest = hashlib.sha256(f"{rule_id}|{loc}|{f['message']}".encode("utf-8")).hexdigest()[:32]
        finding_id = f"remmap-skill-scan/{rule_id}/{digest}"
        asff_findings.append(
            {
                "SchemaVersion": "2018-10-08",
                "Id": finding_id,
                "ProductArn": product_arn,
                "GeneratorId": f"remmap-skill-scan/{rule_id}",
                "AwsAccountId": aws_account_id,
                "Types": [
                    "Software and Configuration Checks/Vulnerabilities/CVE"
                    if rule_id == "SKL029"
                    else "Software and Configuration Checks/Industry and Regulatory Standards/RemMap AI Security"
                ],
                "FirstObservedAt": now,
                "LastObservedAt": now,
                "CreatedAt": now,
                "UpdatedAt": now,
                "Severity": {
                    "Label": label,
                    "Normalized": normalized,
                    "Original": f["severity"],
                },
                "Title": f"{rule_id}: {meta.get('title', 'Agent skill security finding')}",
                "Description": f["message"],
                "Remediation": {
                    "Recommendation": {
                        "Text": f.get("remediation") or meta.get("help") or "Review and remediate the flagged skill artifact.",
                        "Url": INFO_URI,
                    }
                },
                "ProductFields": {
                    "remmap/tool": "remmap-skill-scan",
                    "remmap/version": __version__,
                    "remmap/score": str(rep["score"]),
                    "remmap/verdict": rep["verdict"],
                    "remmap/category": str(meta.get("category", "security")),
                },
                "Resources": [
                    {
                        "Type": "Other",
                        "Id": loc or ".",
                        "Region": aws_region,
                        "Details": {
                            "Other": {
                                "path": f["path"],
                                "line": str(f.get("line") or 0),
                                "ruleId": rule_id,
                            }
                        },
                    }
                ],
                "Compliance": {"Status": "FAILED"},
                "Workflow": {"Status": "NEW"},
                "RecordState": "ACTIVE",
            }
        )
    return {"Findings": asff_findings}


def render_capability_manifest_text(manifest: dict[str, Any]) -> str:
    lines = ["Capability Manifest:"]
    if manifest.get("skill_md"):
        lines.append(f"  skill_md: {manifest['skill_md']}")
    lines.append(f"  detected: {', '.join(manifest.get('detected') or []) or 'none'}")
    lines.append(f"  declared: {', '.join(manifest.get('declared') or []) or 'none'}")
    undeclared = manifest.get("undeclared_high_risk") or []
    lines.append(f"  undeclared_high_risk: {', '.join(undeclared) or 'none'}")
    caps = manifest.get("capabilities") or {}
    for cap_name, info in caps.items():
        status = "detected" if info.get("detected") else "absent"
        if info.get("undeclared"):
            status += " (UNDECLARED)"
        elif info.get("declared"):
            status += " (declared)"
        lines.append(f"  - {cap_name}: {status} [evidence={info.get('evidence_count', 0)}]")
    return "\n".join(lines) + "\n"


def render(
    rep: dict[str, Any],
    fmt: str,
    *,
    aws_account_id: str = "000000000000",
    aws_region: str = "us-east-1",
    show_manifest: bool = False,
) -> str:
    if fmt == "json":
        if show_manifest and "capability_manifest" in rep:
            return json.dumps(rep["capability_manifest"], indent=2, sort_keys=True) + "\n"
        return json.dumps(rep, indent=2, sort_keys=True) + "\n"
    if fmt in ("markdown", "md"):
        out = render_markdown(rep)
        if show_manifest and rep.get("capability_manifest"):
            out += "\n" + render_capability_manifest_text(rep["capability_manifest"])
        return out
    if fmt == "sarif":
        return json.dumps(to_sarif(rep), indent=2) + "\n"
    if fmt == "asff":
        return json.dumps(to_asff(rep, aws_account_id=aws_account_id, aws_region=aws_region), indent=2) + "\n"
    out = render_text(rep)
    if show_manifest and rep.get("capability_manifest"):
        out += render_capability_manifest_text(rep["capability_manifest"])
    return out
