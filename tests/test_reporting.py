from __future__ import annotations

import json
from pathlib import Path

from python_scanner.core.engine import Scanner
from python_scanner.reporting import to_sarif, write_sarif


def test_sarif_contains_rule_location_and_severity(tmp_path: Path) -> None:
    source = tmp_path / "unsafe.py"
    source.write_text("result = eval(user_input)\n", encoding="utf-8")
    result = Scanner().scan(source)

    payload = json.loads(to_sarif(result))
    run = payload["runs"][0]
    finding = next(item for item in run["results"] if item["ruleId"] == "SEC001")

    assert payload["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "Python Scanner"
    assert finding["level"] == "error"
    assert finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "unsafe.py"
    assert finding["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_sarif_writer_creates_parent_directories(tmp_path: Path) -> None:
    source = tmp_path / "clean.py"
    source.write_text("value = 1\n", encoding="utf-8")
    destination = tmp_path / "reports" / "scan.sarif"

    written = write_sarif(Scanner().scan(source), destination)

    assert written == destination
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["runs"][0]["results"] == []


def test_sarif_cli_writes_report(tmp_path: Path, capsys) -> None:
    from python_scanner.cli import main

    source = tmp_path / "unsafe.py"
    source.write_text("result = eval(user_input)\n", encoding="utf-8")
    destination = tmp_path / "reports" / "scan.sarif"

    exit_code = main([str(source), "--format", "sarif", "--output", str(destination)])
    output = capsys.readouterr().out

    assert exit_code == 0
    assert "Report written to" in output
    assert json.loads(destination.read_text(encoding="utf-8"))["version"] == "2.1.0"
