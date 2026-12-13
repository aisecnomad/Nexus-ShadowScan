"""Offline native pin comparison, plus an opt-in round trip with the pinned companion."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from shadowscan.config import ConnectorSpec, ScanConfig
from shadowscan.engine import Engine
from shadowscan.tool_pins import FINGERPRINT_KEY, FINGERPRINT_PROFILE
from tools import interop

TOOL = {"name": "get_issue", "description": "Fetch an issue", "inputSchema": {"type": "object"}}
# Independently emitted by SymBiote 0.3.0. The two-CLI test below also checks the actual producer.
EXPECTED = "sha256:0e94dfba4073e1bfd2bb0a6ecbd644f6c85c97f0d12c77d1f391f4d80cd88e0f"


def _write(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def pair(tmp_path, index):
    source = tmp_path / "tools.json"
    _write(source, [{"server": "docs", "tools": [TOOL]}])
    config = ScanConfig(connectors=[ConnectorSpec("endpoint.mcp", {"input": str(source)})])
    report = Engine(config, index).run().to_dict()
    native = {
        "metadata": {
            "spec_version": "1.2.0",
            "tool_name": "nexus-symbiote",
            "completeness": {
                "scope": "repository",
                "scan_failures": [],
                "collectors_completed": ["mcp"],
                "scanner_status": {"mcp": "complete"},
            },
        },
        "dependencies": [
            {"source_ref": "server:one", "target_ref": "tool:one", "relationship": "provides-tool"}
        ],
        "components": [
            {
                "bom_ref": "server:one",
                "component_type": "mcp-server",
                "properties": {"collection_mode": "static-config"},
                "name": "docs",
                "tool_count": 1,
                "tool_refs": ["tool:one"],
            },
            {
                "bom_ref": "tool:one",
                "component_type": "tool",
                "properties": {
                    "collection_mode": "static-config",
                    "definition_hash_subject": "original-declared-descriptor",
                },
                "name": TOOL["name"],
                "mcp_server_ref": "server:one",
                "definition_hash": EXPECTED,
                "definition_hash_version": FINGERPRINT_PROFILE,
            },
        ],
    }
    return native, report


def _compare(tmp_path, pair):
    native, report = tmp_path / "native.json", tmp_path / "report.json"
    digest = _write(native, pair[0])
    _write(report, pair[1])
    return interop.compare(native, report, digest)


def test_exact_match_and_drift_keep_approval_out_of_scope(tmp_path, pair):
    code, result = _compare(tmp_path, pair)
    assert code == 0 and result["status"] == "match" and result["matched"] == 1
    item = pair[1]["findings"][0]
    assert item["shadow"] is None and item["registry_match"] is None
    item["metadata"][FINGERPRINT_KEY]["digest"] = "sha256:" + "f" * 64
    code, result = _compare(tmp_path, pair)
    assert code == 2 and result["changed_findings"] == [0]
    item["metadata"]["server"] = "Docs"
    item["resource"] = "Docs/get_issue"
    code, result = _compare(tmp_path, pair)
    assert code == 3 and result["unobserved_components"] == [1] and result["added_findings"] == [0]


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("metadata", "spec_version"), "1.3.0"),
        (("metadata", "completeness", "scope"), "shadowscan-imported"),
        (("metadata", "completeness", "scanner_status", "mcp"), "partial"),
        (("metadata", "completeness", "scan_failures"), ["failure"]),
        (("metadata", "completeness", "collectors_completed"), []),
        (("dependencies",), []),
        (("dependencies", 0, "source_ref"), "server:other"),
        (("components",), []),
        (("components", 0, "tool_count"), True),
        (("components", 0, "name"), "[REDACTED]"),
        (("components", 0, "tool_refs"), ["tool:missing"]),
        (("components", 1, "bom_ref"), "server:one"),
        (("components", 1, "mcp_server_ref"), "server:other"),
        (("components", 1, "definition_hash"), "sha256:abcd"),
        (("components", 1, "definition_hash_version"), "tooldef/v1"),
        (("components", 1, "properties", "collection_mode"), "import"),
    ],
)
def test_invalid_or_unbound_native_claims_are_incomparable(tmp_path, pair, path, value):
    obj = pair[0]
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = value
    with pytest.raises(interop.Incomparable):
        _compare(tmp_path, pair)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("summary", "complete"), False),
        (("summary", "total"), 2),
        (("summary", "tolerated_gaps"), 1),
        (("summary", "errors"), True),
        (("stats", 0, "findings"), 2),
        (("stats", 0, "warnings"), ["warning"]),
        (("collection_scope", "comparable"), False),
        (("findings", 0, "resource"), "other/get_issue"),
        (("findings", 0, "metadata", FINGERPRINT_KEY), None),
        (("findings", 0, "metadata", FINGERPRINT_KEY, "profile"), "other"),
    ],
)
def test_partial_or_unverifiable_observations_fail_closed(tmp_path, pair, path, value):
    obj = pair[1]
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = value
    with pytest.raises(interop.Incomparable):
        _compare(tmp_path, pair)


def test_extra_tool_and_duplicate_names(tmp_path, pair):
    report = pair[1]
    extra = copy.deepcopy(report["findings"][0])
    extra["id"] = "another"
    report["findings"].append(extra)
    report["stats"][0]["findings"] = 2
    report["summary"].update(total=2, by_surface={"endpoint": 2}, by_kind={"mcp-server": 2})
    with pytest.raises(interop.Incomparable, match="ambiguous-observation"):
        _compare(tmp_path, pair)
    extra["metadata"]["tool"] = "get_doc"
    extra["resource"] = "docs/get_doc"
    code, result = _compare(tmp_path, pair)
    assert code == 2 and result["added_findings"] == [1] and result["matched"] == 1


def test_no_link_following_or_raw_error_publication(tmp_path, pair, capsys):
    native, report = tmp_path / "native.json", tmp_path / "report.json"
    pin = _write(native, pair[0])
    _write(report, pair[1])
    link = tmp_path / "link"
    link.symlink_to(native)
    for path, digest in [(link, pin), (native, "c" * 64)]:
        assert interop.main([str(path), str(report), "--baseline-sha256", digest]) == 3
        assert json.loads(capsys.readouterr().out)["status"] == "incomplete"
    native.write_bytes(b'{"do-not-print":1,"do-not-print":2}')
    args = [str(native), str(report), "--baseline-sha256", hashlib.sha256(native.read_bytes()).hexdigest()]
    assert interop.main(args) == 3
    captured = capsys.readouterr()
    assert "do-not-print" not in captured.out + captured.err


@pytest.mark.skipif("SHADOWSCAN_SYMBIOTE_BIN" not in os.environ, reason="requires the pinned companion CLI")
def test_two_cli_contract(tmp_path):
    """The scheduled job supplies a separate locked installation of the pinned SymBiote checkout."""
    companion = Path(os.environ["SHADOWSCAN_SYMBIOTE_BIN"])
    assert companion.is_absolute() and companion.is_file()
    scanner = [sys.executable, "-I", "-m", "shadowscan"]

    def run(*args, expected=0):
        result = subprocess.run(args, capture_output=True, text=True, timeout=90, check=False)
        assert result.returncode == expected, result.stderr
        return result.stdout

    assert run(companion, "--version").strip().endswith("version 0.3.0")
    project = tmp_path / "project"
    project.mkdir()
    (project / "agent.py").write_text("from crewai import Agent\nagent = Agent(role='researcher')\n")
    (project / "agent.yaml").write_text(
        "id: acme:research-assistant\nname: research-assistant\nversion: '1.4'\n"
        "purpose: Search documents\nframework: crewai\nowner: platform-security\nautonomy_level: L2-agent\n"
    )
    server = {"command": "npx", "args": ["docs-mcp@1.2.3"], "tools": [TOOL]}
    _write(project / ".mcp.json", {"mcpServers": {"docs": server}})
    baseline = tmp_path / "baseline.json"
    run(companion, "scan", project, "--no-project-policy", "-o", baseline)
    run(*scanner, "inventory", "check", baseline, expected=1)
    exported = tmp_path / "approved.json"
    run(
        companion,
        "export-inventory",
        baseline,
        "--format",
        "shadowscan-simple",
        "--resource-prefix",
        project,
        "-o",
        exported,
    )
    report = tmp_path / "project.json"
    run(*scanner, "code", project, "--inventory", exported, "--format", "json", "-o", report)
    findings = json.loads(report.read_bytes())["findings"]
    assert {(f["identity_discriminator"], f["shadow"]) for f in findings} == {
        ("project", False),
        ("mcp-config", True),
    }
    imported = tmp_path / "import.json"
    # Synthetic reports in this isolated test have no signature. Their assurance must stay unverified.
    run(companion, "import-shadowscan", report, "-o", imported, "--report-only", "--allow-unsigned-discovery")
    run(companion, "verify-discovery", imported, report, "--projection")
    coverage = json.loads(imported.read_bytes())["metadata"]["completeness"]
    assert coverage["source_unmapped_count"] == 0
    assert coverage["scanner_status"]["shadowscan"] == "partial"
    assert coverage["discovery_verification"]["status"] == "unverified"
    assert coverage["source_report_digest"] == "sha256:" + hashlib.sha256(report.read_bytes()).hexdigest()
    digest = hashlib.sha256(baseline.read_bytes()).hexdigest()
    for code, description in [(0, TOOL["description"]), (2, "Fetch a different document")]:
        source = tmp_path / "tools.json"
        _write(source, [{"server": "docs", "tools": [{**TOOL, "description": description}]}])
        observed = tmp_path / f"observed-{code}.json"
        run(*scanner, "run", "endpoint.mcp", "--set", f"input={source}", "--format", "json", "-o", observed)
        text = run(
            sys.executable,
            "-m",
            "tools.interop",
            baseline,
            observed,
            "--baseline-sha256",
            digest,
            expected=code,
        )
        assert json.loads(text)["status"] == ("match" if code == 0 else "drift")
