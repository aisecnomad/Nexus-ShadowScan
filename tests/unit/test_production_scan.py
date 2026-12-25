"""Production-mode acceptance with synthetic local inputs and no live credentials."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from shadowscan.cli import _exit_code, _incomplete_explanation, main
from shadowscan.config import ConfigValidationError, ConnectorSpec, ProductionPolicy, ScanConfig
from shadowscan.coverage import CoverageGap, CoverageLedger, CoveragePolicy
from shadowscan.engine import Engine
from shadowscan.models import ScanResult, ScanStats, now_iso
from shadowscan.production import enforce_production_result, validate_production_jobs
from shadowscan.utils.output import check_new_private_output, write_private_text


def _job(root: Path, label: str = "service") -> dict[str, str]:
    root.mkdir()
    (root / "agent.py").write_text("from crewai import Agent\nAgent(role='r')\n")
    return {"name": "code.filesystem", "label": label, "path": str(root)}


@pytest.fixture
def job(tmp_path: Path) -> tuple[Path, Path]:
    config = tmp_path / "policy.yaml"
    config.write_text(json.dumps({"connectors": [_job(tmp_path / "source")], "options": {"fail_on": "low"}}))
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    return config, private / "report.json"


def _args(config: Path, output: Path, level: str = "high") -> list[str]:
    return [
        "scan",
        "-c",
        str(config),
        "--production",
        "--expect-connector",
        "code.filesystem=service",
        "--fail-on",
        level,
        "--output",
        str(output),
    ]


@pytest.mark.parametrize(("threshold", "expected"), [("critical", 0), ("info", 2)])
def test_private_report_keeps_findings_and_cannot_be_replaced(
    job: tuple[Path, Path], threshold: str, expected: int
) -> None:
    config, output = job
    args = _args(config, output, threshold)
    run = CliRunner().invoke(main, args)
    assert run.exit_code == expected, run.output
    assert run.stdout == "" and str(output) not in run.stderr
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    saved = output.read_bytes()
    report = json.loads(saved)
    assert report["findings"] and report["summary"]["complete"]
    assert report["collection_scope"]["production_policy"] == {
        "schema": "shadowscan.production/v1",
        "expected_instances": 1,
        "fail_on": threshold,
    }
    retry = CliRunner().invoke(main, args)
    assert retry.exit_code == 1 and "new output file" in retry.output
    assert str(output) not in retry.output and output.read_bytes() == saved


def test_config_order_precedes_stats_sorting(job: tuple[Path, Path]) -> None:
    config, output = job
    jobs = [_job(config.parent / name, name) for name in ("zeta", "alpha")]
    config.write_text(json.dumps({"connectors": jobs}))
    args = [
        "scan",
        "-c",
        str(config),
        "--production",
        "-o",
        str(output),
        "-f",
        "json",
        "--fail-on",
        "critical",
    ]
    first = ["--expect-connector", "code.filesystem=zeta"]
    second = ["--expect-connector", "code.filesystem=alpha"]
    assert CliRunner().invoke(main, args + second + first).exit_code == 1
    assert not output.exists()
    run = CliRunner().invoke(main, args + first + second)
    assert run.exit_code == 0, run.output
    assert [s["connector"] for s in json.loads(output.read_bytes())["stats"]] == ["alpha", "zeta"]


@pytest.mark.parametrize(
    ("flags", "error"),
    [
        (["--production"], "used together"),
        (["--expect-connector", "code.filesystem=service"], "used together"),
        (["--production", "--expect-connector", "code.filesystem=service"], "explicit --fail-on"),
        (["--production", "--expect-connector", "code.filesystem=service", "--fail-on", "low"], "--output"),
    ],
)
def test_policy_cannot_be_enabled_partially(job: tuple[Path, Path], flags: list[str], error: str) -> None:
    config, output = job
    result = CliRunner().invoke(main, ["scan", "-c", str(config), *flags])
    assert result.exit_code == 1 and error in result.output
    assert not output.exists()


@pytest.mark.parametrize(
    "flags",
    [
        ["--only", "service"],
        ["--max-coverage-gap", "0.1"],
        ["--format", "html"],
        ["--min-confidence", "0.01"],
        ["--incremental"],
        ["--dump-records", "private-dump"],
        ["--allow-credential-mixing"],
        ["--expect-connector", "unexpected-job"],
    ],
)
def test_no_collection_for_invalid_policies(
    job: tuple[Path, Path], flags: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Engine, "_collect", lambda *_a, **_k: pytest.fail("collection started"))
    config, output = job
    run = CliRunner().invoke(main, [*_args(config, output), *flags])
    assert run.exit_code == 1 and "production" in run.output, run.output
    assert not output.exists() and "unexpected-job" not in run.output


@pytest.mark.parametrize(
    "extra",
    [
        {"enabled": False},
        {"profile": "ci"},
        {"include": ["agent.py"]},
        {"exclude": ["agent.py"]},
        {"oversize_skip_globs": ["*.py"]},
        {"staged": True},
        {"triage": True},
        {"diff_base": "main"},
        {"max_coverage_gap": 0.1},
        {"config": {"label": "different"}},
    ],
)
def test_scope_changes_are_refused(job: tuple[Path, Path], extra: dict[str, object]) -> None:
    config, output = job
    data = json.loads(config.read_text())
    data["connectors"][0].update(extra)
    config.write_text(json.dumps(data))
    run = CliRunner().invoke(main, _args(config, output))
    assert run.exit_code == 1 and "production" in run.output, run.output
    assert not output.exists()


def test_policy_in_source_cannot_approve_the_scan(job: tuple[Path, Path]) -> None:
    config, output = job
    inside = config.parent / "source" / "policy.yaml"
    config.rename(inside)
    run = CliRunner().invoke(main, _args(inside, output))
    assert run.exit_code == 1 and "configuration file outside" in run.output
    assert str(inside) not in run.output and not output.exists()


def test_broad_inventory_warning_blocks_acceptance_even_with_risk_match(job: tuple[Path, Path]) -> None:
    config, output = job
    inventory = config.parent / "inventory.yaml"
    inventory.write_text("agents: [{agent_id: approved, owner: x, resources: ['*']}]\n")
    args = [*_args(config, output, "info"), "--inventory", str(inventory)]
    run = CliRunner().invoke(main, args)
    assert run.exit_code == 3, run.output
    report = json.loads(output.read_bytes())
    assert report["findings"] and not report["summary"]["complete"]
    assert "engine.production" in {s["connector"] for s in report["stats"] if s["incomplete"]}
    assert "engine.inventory" in {s["connector"] for s in report["stats"] if s["warnings"]}
    assert str(inventory) not in run.output and not run.stdout


@pytest.mark.parametrize("labels", [("same", "same"), ("engine",), ("engine.inventory",)])
def test_connector_ids_must_be_unambiguous(labels: tuple[str, ...], tmp_path: Path) -> None:
    specs = [ConnectorSpec("cloud.aws", label=label) for label in labels]
    policy = ProductionPolicy(tuple(f"cloud.aws={label}" for label in labels), str(tmp_path / "new.json"))
    config = ScanConfig(connectors=specs, fail_on="high", max_coverage_gap=0, production=policy)
    with pytest.raises(ConfigValidationError, match="connector IDs"):
        validate_production_jobs(config, specs, None)


@pytest.mark.parametrize(
    "case", ["omission", "path", "gap", "malformed", "missing", "not_run", "cached", "reason"]
)
def test_incomplete_policy_evidence_survives_as_an_incomplete_report(case: str, tmp_path: Path) -> None:
    policy = ProductionPolicy(("code.filesystem",), str(tmp_path / "private.json"))
    config = ScanConfig(connectors=[ConnectorSpec("code.filesystem")], production=policy, fail_on="info")
    record = ScanStats(connector="code.filesystem", name="code.filesystem", started_at=now_iso())
    record.declared_omissions = int(case == "omission")
    record.declared_paths = ["agent.py"] if case == "path" else []
    record.cached = case == "cached"
    if case == "reason":
        record.incomplete_reasons = {"unscanned-input": 1}
    if case == "malformed":
        record.coverage = {}
    if case == "gap":
        ledger = CoverageLedger()
        ledger.note_examined(1000)
        ledger.record(CoverageGap(detail="unread file"))
        _, record.coverage = ledger.evaluate(CoveragePolicy())
        assert record.coverage["within_budget"]
    scope = {"not_run": ["unused"]} if case == "not_run" else {}
    stats = [] if case == "missing" else [record]
    result = ScanResult(stats=stats, collection_scope=scope)
    enforce_production_result(config, config.connectors, stats, scope, result.started_at)
    assert _exit_code(result, "info") == 3
    assert stats[-1].connector == "engine.production"
    assert "did not count" not in _incomplete_explanation(result)


def test_publication_rechecks_parent_mode(job: tuple[Path, Path]) -> None:
    _, output = job
    check_new_private_output(output)
    output.parent.chmod(0o750)
    with pytest.raises(ValueError, match="0700"):
        write_private_text(output, "private", exclusive=True)
    assert not output.exists()


def test_publication_preserves_concurrent_writer(
    job: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, output = job
    check_new_private_output(output)
    link = os.link

    def claimed(*args, **kwargs):
        output.write_text("earlier run")
        link(*args, **kwargs)

    monkeypatch.setattr(os, "link", claimed)
    with pytest.raises(FileExistsError):
        write_private_text(output, "new run", exclusive=True)
    assert output.read_text() == "earlier run"
    assert list(output.parent.iterdir()) == [output]


@pytest.mark.parametrize(
    ("flags", "private", "instance"),
    [
        ([], False, False),
        (["--allow-private-origin"], True, False),
        (["--allow-instance-credentials"], False, True),
        (["--deny-private-origin", "--deny-instance-credentials"], False, False),
    ],
)
def test_elevated_access_needs_an_independent_job_approval(
    job: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, flags: list[str], private: bool, instance: bool
) -> None:
    config, output = job
    data = json.loads(config.read_text())
    data["options"].update(allow_instance_credentials=True, allow_private_origin=True)
    data["connectors"][0]["allow_private_origin"] = True
    config.write_text(json.dumps(data))
    observed: list[ScanConfig] = []

    def capture(cfg, *_args, **_kwargs):
        observed.append(cfg)

    monkeypatch.setattr("shadowscan.cli._run_and_emit", capture)
    result = CliRunner().invoke(main, [*_args(config, output), *flags])
    assert result.exit_code == 0, result.output
    [cfg] = observed
    assert cfg.allow_instance_credentials is instance
    assert cfg.allow_private_origin is private and cfg.deny_private_origin is not private
    assert cfg.max_coverage_gap == 0.0


def test_production_rejects_a_gap_that_the_normal_scan_tolerates(job: tuple[Path, Path]) -> None:
    config, output = job
    root = config.parent / "source"
    for i in range(32):
        (root / f"module{i}.py").write_text(f"VALUE = {i}\n")
    (root / "tests").mkdir()
    (root / "tests" / "missing").symlink_to(root / "absent")
    ordinary = CliRunner().invoke(main, ["scan", "-c", str(config), "-f", "json", "--fail-on", "critical"])
    assert ordinary.exit_code == 0, ordinary.output
    public = json.loads(ordinary.stdout)
    assert public["summary"]["tolerated_gaps"] == 1
    assert "production_policy" not in public["collection_scope"]
    production = CliRunner().invoke(main, _args(config, output, "info"))
    assert production.exit_code == 3, production.output
    report = json.loads(output.read_bytes())
    assert report["findings"] and not report["summary"]["complete"]
    assert report["stats"][0]["coverage"]["max_gap_ratio"] == 0
    assert "did not count" not in production.output
