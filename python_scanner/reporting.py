from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from python_scanner.core.models import ScanResult


def to_json(result: ScanResult, *, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=indent)


def to_sarif(result: ScanResult, *, indent: int = 2) -> str:
    """Serialize findings as SARIF 2.1.0 for code-scanning integrations."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level_by_severity = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    for finding in result.findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
            },
        )
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": finding.path.replace("\\", "/")}
            }
        }
        if finding.line is not None:
            region: dict[str, int] = {"startLine": finding.line}
            if finding.column is not None:
                region["startColumn"] = finding.column
            location["physicalLocation"]["region"] = region
        result_item: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": level_by_severity[finding.severity],
            "message": {"text": finding.message},
            "locations": [location],
            "properties": {
                "severity": finding.severity,
                "category": finding.category,
            },
        }
        if finding.suggestion:
            result_item["properties"]["suggestion"] = finding.suggestion
        results.append(result_item)

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Python Scanner",
                        "informationUri": "https://github.com/TahaDev24/Python-Scanner",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=indent)


def write_json(result: ScanResult, destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(to_json(result) + "\n", encoding="utf-8")
    return path


def write_sarif(result: ScanResult, destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(to_sarif(result) + "\n", encoding="utf-8")
    return path


def to_text(result: ScanResult) -> str:
    lines = [
        f"Python Scanner — {result.target}",
        "=" * 72,
        f"Score: {result.score}/100",
        f"Files scanned: {result.scanned_files} | skipped: {result.skipped_files}",
        f"Findings: {len(result.findings)} | Duration: {result.duration_seconds:.2f}s",
        "",
        "Category scores:",
    ]
    lines.extend(f"  {name:18} {score:3}/100" for name, score in result.category_scores.items())
    lines.append("")
    if not result.findings:
        lines.append("No findings from the enabled built-in rules.")
    for item in result.findings:
        location = f"{item.path}:{item.line}" if item.line else item.path
        lines.append(f"[{item.severity.upper():8}] {item.rule_id} {location} — {item.title}")
        lines.append(f"           {item.message}")
        if item.suggestion:
            lines.append(f"           Suggestion: {item.suggestion}")
    if result.errors:
        lines.extend(["", "Scan warnings:"])
        lines.extend(f"  - {error}" for error in result.errors)
    return "\n".join(lines)
