from pathlib import Path

from python_scanner.core.config import ScannerConfig
from python_scanner.core.engine import Scanner
from python_scanner.core.models import Finding
from python_scanner.core.scoring import calculate_scores
from python_scanner.cli import main


def test_scans_python_file_and_reports_mutable_default(tmp_path: Path):
    source = tmp_path / "sample.py"
    source.write_text("def collect(items=[]):\n    return items\n", encoding="utf-8")
    result = Scanner().scan(source)
    assert result.scanned_files == 1
    assert any(item.rule_id == "QLT002" for item in result.findings)
    assert result.score < 100


def test_syntax_error_is_reported(tmp_path: Path):
    source = tmp_path / "broken.py"
    source.write_text("def broken(:\n    pass\n", encoding="utf-8")
    result = Scanner().scan(source)
    assert any(item.rule_id == "SYN001" for item in result.findings)


def test_excluded_directory_is_skipped(tmp_path: Path):
    hidden = tmp_path / ".venv" / "lib.py"
    hidden.parent.mkdir()
    hidden.write_text("x = 1\n", encoding="utf-8")
    result = Scanner().scan(tmp_path)
    assert result.scanned_files == 0
    assert result.skipped_files == 1


def test_score_is_bounded():
    items = [
        Finding("X", "Example", "Message", "high", "quality", "x.py"),
        Finding("Y", "Example", "Message", "low", "security", "y.py"),
    ]
    overall, categories = calculate_scores(items)
    assert overall == 86
    assert categories["quality"] == 88
    assert categories["security"] == 98


def test_invalid_config_value_is_rejected(tmp_path: Path):
    config_file = tmp_path / ".python-scanner.toml"
    config_file.write_text("[scanner]\nmax_files = 0\n", encoding="utf-8")
    try:
        ScannerConfig.from_file(config_file)
    except ValueError as exc:
        assert "positive integer" in str(exc)
    else:
        raise AssertionError("Invalid config should fail")


def test_local_import_cycle_is_reported(tmp_path: Path):
    (tmp_path / "alpha.py").write_text("import beta\n", encoding="utf-8")
    (tmp_path / "beta.py").write_text("import alpha\n", encoding="utf-8")
    result = Scanner().scan(tmp_path)
    assert any(item.rule_id == "ARC001" for item in result.findings)


def test_exclude_matching_preserves_dot_directories():
    config = ScannerConfig()
    assert config.is_excluded(".venv/lib/python3.13/site.py")
    assert config.is_excluded("./.venv/lib/python3.13/site.py")
    assert config.is_excluded(".git/objects/example")
    assert not config.is_excluded("src/python_scanner/cli.py")


from python_scanner.analyzers.dependencies import DependencyAnalyzer


def test_import_statements_are_analyzed_without_attribute_errors(tmp_path: Path):
    source = tmp_path / "sample.py"
    source.write_text(
        "import requests\nimport yaml.helpers\nfrom rich.console import Console\n",
        encoding="utf-8",
    )

    findings = DependencyAnalyzer().analyze_project(tmp_path, [source])

    assert {item.message for item in findings} == {
        "Import 'requests' was not found in supported requirements manifests.",
        "Import 'yaml' was not found in supported requirements manifests.",
        "Import 'rich' was not found in supported requirements manifests.",
    }


def test_declared_dependencies_are_not_reported(tmp_path: Path):
    source = tmp_path / "sample.py"
    source.write_text("import requests\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests>=2.0\n", encoding="utf-8")

    assert DependencyAnalyzer().analyze_project(tmp_path, [source]) == []


def test_cli_repeatable_exclude_patterns_filter_scan(tmp_path: Path, capsys):
    (tmp_path / "app.py").write_text("value = 1\\n", encoding="utf-8")
    generated = tmp_path / "generated"
    generated.mkdir()
    (generated / "build.py").write_text("value = 2\\n", encoding="utf-8")

    exit_code = main([str(tmp_path), "--exclude", "generated/**"])
    output = capsys.readouterr().out

    assert exit_code == 0
    assert "Files scanned: 1" in output
