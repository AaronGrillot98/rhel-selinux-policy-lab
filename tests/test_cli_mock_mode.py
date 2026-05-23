# SPDX-License-Identifier: MIT
"""Tests for the Typer CLI — all in offline / mock mode.

These exercise the CLI surface end-to-end via Typer's CliRunner. No SELinux,
Linux, or root privileges are required.
"""

import json
from pathlib import Path

from selinux_lab.cli import app
from typer.testing import CliRunner

runner = CliRunner()


def test_mock_demo_runs_and_lists_categories() -> None:
    result = runner.invoke(app, ["mock-demo"])
    assert result.exit_code == 0
    assert "Mock Demo" in result.stdout
    assert "SELinux Denial Summary" in result.stdout


def test_explain_known_topic() -> None:
    result = runner.invoke(app, ["explain", "avc"])
    assert result.exit_code == 0
    assert "AVC" in result.stdout


def test_explain_known_topic_is_case_insensitive() -> None:
    result = runner.invoke(app, ["explain", "CONTEXTS"])
    assert result.exit_code == 0


def test_explain_unknown_topic_exits_non_zero() -> None:
    result = runner.invoke(app, ["explain", "no-such-topic"])
    assert result.exit_code != 0
    assert "Unknown topic" in result.stdout


def test_checklist_prints_steps() -> None:
    result = runner.invoke(app, ["checklist"])
    assert result.exit_code == 0
    assert "Triage Checklist" in result.stdout


def test_version_prints_version_number() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "selinux-lab" in result.stdout


def test_analyze_missing_file_exits_non_zero(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.log"
    result = runner.invoke(app, ["analyze", str(missing)])
    assert result.exit_code == 1
    assert "not found" in result.stdout.lower()


def test_analyze_empty_log_reports_no_records(tmp_path: Path) -> None:
    log = tmp_path / "empty.log"
    log.write_text("# nothing here\n", encoding="utf-8")
    result = runner.invoke(app, ["analyze", str(log)])
    assert result.exit_code == 0
    assert "No AVC records" in result.stdout


def test_analyze_real_log_writes_markdown_report(tmp_path: Path, raw_audit_log_text: str) -> None:
    log = tmp_path / "audit.log"
    log.write_text(raw_audit_log_text, encoding="utf-8")
    out = tmp_path / "report.md"
    result = runner.invoke(app, ["analyze", str(log), "--save", str(out)])
    assert result.exit_code == 0
    assert out.exists()
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# SELinux Denial Analysis Report")


def test_analyze_json_output_is_parseable(tmp_path: Path, raw_audit_log_text: str) -> None:
    log = tmp_path / "audit.log"
    log.write_text(raw_audit_log_text, encoding="utf-8")
    result = runner.invoke(app, ["analyze", str(log), "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["schema"] == "selinux-lab/v1"
    assert data["denial_count"] >= 1


def test_analyze_save_with_empty_log_still_writes_file(tmp_path: Path) -> None:
    log = tmp_path / "empty.log"
    log.write_text("", encoding="utf-8")
    out = tmp_path / "empty-report.md"
    result = runner.invoke(app, ["analyze", str(log), "--save", str(out)])
    assert result.exit_code == 0
    assert out.exists()
