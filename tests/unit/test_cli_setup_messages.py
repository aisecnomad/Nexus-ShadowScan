"""First-run commands work as documented, and connector diagnostics read once, not twice."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest
from click.testing import CliRunner

from shadowscan.cli import main
from shadowscan.engine import Engine
from shadowscan.models import Evidence, ScanResult, ScanStats

QUICKSTART = Path(__file__).parents[2] / "docs" / "getting-started" / "quickstart.md"


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_first_quickstart_command_runs_on_a_fresh_checkout(tmp_path, monkeypatch):
    block = re.search(r"```bash\n(.*?)```", QUICKSTART.read_text(encoding="utf-8"), re.S)
    assert block is not None
    first = shlex.split(block.group(1).splitlines()[0])
    assert first[:2] == ["shadowscan", "code"]
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(main, first[1:])

    assert result.exit_code == 0, result.output


def test_missing_inventory_path_message_says_how_to_fix_it(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    missing = tmp_path / "inventory"

    result = CliRunner().invoke(main, ["code", str(source), "-i", str(missing)])

    assert result.exit_code == 1, result.output
    text = _flat(result.output)
    assert f"inventory path not found: {missing}" in text
    assert "omit" in text and "agent-card.yaml" in text


def _incomplete_json(tmp_path, config_text: str) -> dict:
    config = tmp_path / "scan.yaml"
    config.write_text(config_text, encoding="utf-8")
    out = tmp_path / "report.json"
    result = CliRunner().invoke(main, ["scan", "-c", str(config), "-f", "json", "-o", str(out)])
    assert result.exit_code == 3, result.output
    return json.loads(out.read_text(encoding="utf-8"))


def test_unknown_connector_reason_is_not_a_quoted_keyerror(tmp_path):
    report = _incomplete_json(tmp_path, "connectors:\n  - name: code.nope\n")

    (error,) = report["stats"][0]["errors"]
    assert error.startswith("code.nope: unknown connector 'code.nope'. Known: ")
    assert "KeyError" not in error and '"' not in error[:40]


@pytest.mark.parametrize(
    ("options", "exit_code"),
    [([], 0), (["--format", "table", "--fail-on", "info"], 2), (["--fail-on", "info"], 3)],
)
def test_table_file_keeps_findings_and_diagnostics_out_of_logs(
    tmp_path, monkeypatch, make_finding, options, exit_code
):
    findings = [
        make_finding(
            title="PrivateTitle",
            resource="PrivateResource",
            owner="PrivateOwner",
            evidence=[Evidence(signal="test", description="PrivateEvidence")],
        ),
        make_finding(resource="PrivateSecond"),
    ]
    stats = ScanStats("code.filesystem", "now", findings=2, warnings=["PrivateWarning"])
    if exit_code == 3:
        stats.incomplete = True
        stats.errors = ["PrivateError"]
        stats.incomplete_reasons = {"timeout": 1}
    report = ScanResult(findings=findings, stats=[stats])
    monkeypatch.setattr(Engine, "run", lambda self, **kwargs: report)
    out = tmp_path / "PrivateDestination.json"
    args = ["-v", "code", str(tmp_path), "--max-rows", "1", *options, "-o", str(out)]
    result = CliRunner().invoke(main, args)

    assert result.exit_code == exit_code, result.output
    assert result.stdout == ""
    assert "Private" not in result.stderr
    assert "table format saves JSON" in _flat(result.stderr)
    if exit_code == 3:
        assert "scan incomplete (exit 3): timeout 1" in _flat(result.stderr)
    assert json.loads(out.read_text(encoding="utf-8")) == report.to_dict()
    assert out.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("destination", ["", "PrivateDirectory/report.json"])
def test_failed_file_output_never_falls_back_to_the_table(tmp_path, monkeypatch, destination):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["code", ".", "--output", destination])

    assert result.exit_code == 1, result.output
    assert result.stdout == ""
    assert "PrivateDirectory" not in result.stderr
    assert "could not write report" in result.stderr


@pytest.mark.parametrize("command", ["code", "scan", "merge"])
def test_report_option_rejects_a_directory_without_disclosing_its_name(tmp_path, command):
    source = tmp_path / "source.json"
    source.write_text("{}")
    destination = tmp_path / "PrivateDestination"
    destination.mkdir()
    args = {
        "code": ["code", str(tmp_path)],
        "scan": ["scan", "-c", str(source), "--production", "--expect-connector", "code.filesystem"],
        "merge": ["merge", str(source)],
    }
    run = CliRunner().invoke(main, [*args[command], "-o", str(destination)])
    assert run.exit_code == 1 and "--output" in run.stderr
    assert "directory" in run.stderr
    assert not run.stdout and destination.name not in run.stderr


@pytest.mark.parametrize("fmt", ["table", "markdown"])
def test_connector_prefix_is_not_repeated_in_reports(tmp_path, fmt):
    config = tmp_path / "scan.yaml"
    config.write_text(f"connectors:\n  - name: code.filesystem\n    path: {tmp_path / 'gone'}\n")

    result = CliRunner().invoke(main, ["scan", "-c", str(config), "-f", fmt])

    assert result.exit_code == 3, result.output
    text = _flat(result.output)
    assert "path not found" in text
    assert "code.filesystem: code.filesystem" not in text and "code.filesystem:** code.filesystem" not in text
