"""Alternative renderings of an audit report: Markdown for people, SARIF for tools.

The JSON report written by agent.py remains the canonical output contract; these
are derived from it and never add information that is not in it.
"""

from __future__ import annotations

import os
from pathlib import Path

from rules import RULES, SEVERITIES

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}


def write_text(path: str, text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, target)


def _md(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: dict) -> str:
    violations = report.get("violations", [])
    counts = {s: sum(1 for v in violations if v["severity"] == s) for s in SEVERITIES}
    lines = [
        "# DevOps Audit Report",
        "",
        f"**Repository:** {report.get('repository', '')}",
        "",
        "| Critical | High | Medium | Low | Total |",
        "|---:|---:|---:|---:|---:|",
        f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} "
        f"| {len(violations)} |",
        "",
    ]
    if not violations:
        lines.append("No violations were found.")
        return "\n".join(lines) + "\n"

    lines += ["## Summary", "", "| Severity | Rule | Location | Issue |", "|---|---|---|---|"]
    for v in violations:
        loc = v["file"] or "repository"
        if v["line"]:
            loc += f":{v['line']}"
        desc = _md(v["description"])
        lines.append(f"| {v['severity']} | {v['rule_id']} | `{_md(loc)}` | {desc} |")
    lines += ["", "## Findings", ""]
    for i, v in enumerate(violations, 1):
        rule = RULES.get(v["rule_id"])
        title = rule.title if rule else v["description"]
        loc = v["file"] or "repository-wide"
        if v["line"]:
            loc += f", line {v['line']}"
        lines += [
            f"### {i}. [{v['severity'].upper()}] {v['rule_id']}: {title}",
            "",
            f"- **Location:** {loc}",
            f"- **Category:** {v['category']}",
            f"- **Issue:** {v['description']}",
            f"- **Evidence:** {v['evidence']}",
            f"- **Recommendation:** {v['recommendation']}",
            "",
        ]
    return "\n".join(lines)


def to_sarif(report: dict) -> dict:
    violations = report.get("violations", [])
    used = sorted({v["rule_id"] for v in violations})
    rules = []
    for rule_id in used:
        rule = RULES.get(rule_id)
        sample = next(v for v in violations if v["rule_id"] == rule_id)
        rules.append({
            "id": rule_id,
            "name": rule_id.replace("-", ""),
            "shortDescription": {"text": rule.title if rule else sample["description"]},
            "fullDescription": {"text": rule.evidence if rule else sample["description"]},
            "properties": {
                "tags": [sample["category"]],
                "security-severity": SECURITY_SEVERITY[sample["severity"]],
            },
        })
    results = []
    for v in violations:
        result = {
            "ruleId": v["rule_id"],
            "level": SARIF_LEVEL[v["severity"]],
            "message": {
                "text": f"{v['description']} Evidence: {v['evidence']} "
                        f"Recommendation: {v['recommendation']}"
            },
            "properties": {"severity": v["severity"], "category": v["category"]},
        }
        if v["file"]:
            location = {"artifactLocation": {"uri": v["file"]}}
            if v["line"]:
                location["region"] = {"startLine": v["line"]}
            result["locations"] = [{"physicalLocation": location}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Repository-Auditor",
                "informationUri": "https://github.com/shahryarahmad11/Repository-Auditor",
                "rules": rules,
            }},
            "results": results,
        }],
    }
