"""Code-scan coverage for plugin references, C# raw strings and unmaterialized gitlinks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from shadowscan.cli import main
from shadowscan.connectors.code.source_ranges import noncode_ranges
from shadowscan.models import Kind

_MANIFEST = {"name": "sample", "mcpServers": "./.mcp.json"}
_TARGET = {"mcpServers": {"docs": {"url": "https://example.invalid/mcp"}}}


def _write(root: Path, rel: str, data: object) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_plugin_reference_and_four_quote_csharp_sample_scan_completely(fixtures, run_connector):
    findings, ctx = run_connector(
        "code.filesystem",
        path=str(fixtures / "code_scan_completion"),
        strict_coverage=True,
        use_git=False,
    )
    assert not ctx.stats.incomplete, (ctx.stats.errors, ctx.stats.warnings)
    assert not any(f.kind == Kind.AGENT for f in findings)
    [finding] = [f for f in findings if f.kind == Kind.MCP_SERVER]
    assert finding.metadata["path"] == "plugin/.mcp.json"
    assert finding.metadata["client"] == "OpenAI Codex"
    assert finding.metadata["plugin_clients"] == ["OpenAI Codex"]
    assert finding.metadata["server_count"] == 1


@pytest.mark.parametrize("both", [False, True])
def test_shared_target_is_reported_only_once(tmp_path, run_connector, both):
    _write(tmp_path, ".claude-plugin/plugin.json", _MANIFEST)
    _write(tmp_path, ".mcp.json", _TARGET)
    if both:
        _write(tmp_path, ".codex-plugin/plugin.json", _MANIFEST)
    findings, ctx = run_connector("code.filesystem", path=str(tmp_path), use_git=False)
    assert not ctx.stats.incomplete
    [finding] = [f for f in findings if f.kind == Kind.MCP_SERVER]
    assert finding.metadata["plugin_clients"] == (
        ["Claude Code", "OpenAI Codex"] if both else ["Claude Code"]
    )


@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        "{}",
        '{"mcpServers": {}}',
        '{"mcpServers": {"ok":{"command":"a"}, "broken": 5}}',
        '{"mcpServers": {"ok":{"command":"a"}}, "mcpServers":{}}',
        '{"mcpServers": {"ok":{"command":"a"}}, "mcp_servers":{}}',
        '{"mcpServers": {"ok":{"command":"a"}}, "McpServers":{}}',
        '{"mcpServers": {"ok":{"command":"a"}}, "settings":{"mcpServers":{}}}',
        '{"mcpServers": {"ok":{"command":"a"}},}',
        '{"servers":{"s":{"command":"demo"}}}',
        '{"mcpServers":[{"name":"s","command":"demo"}]}',
    ],
)
def test_missing_or_ambiguous_target_keeps_reference_incomplete(tmp_path, run_connector, target):
    _write(tmp_path, ".codex-plugin/plugin.json", _MANIFEST)
    if target is not None:
        (tmp_path / ".mcp.json").write_text(target)
    findings, ctx = run_connector("code.filesystem", path=str(tmp_path), use_git=False)
    assert ctx.stats.incomplete
    assert any("plugin MCP reference" in error for error in ctx.stats.errors)
    assert all("plugin_clients" not in f.metadata for f in findings)


@pytest.mark.parametrize(
    ("path", "manifest"),
    [
        ("plugin.json", _MANIFEST),
        ("x.codex-plugin/plugin.json", _MANIFEST),
        (".codex-plugin/plugin.json", {"mcpServers": "./.mcp.json"}),
        (".codex-plugin/plugin.json", {**_MANIFEST, "servers": {}}),
        (".codex-plugin/plugin.json", {**_MANIFEST, "other": _TARGET}),
        (".codex-plugin/plugin.json", {**_MANIFEST, "mcpServers": "../.mcp.json"}),
        (".codex-plugin/plugin.json", {**_MANIFEST, "mcpServers": "./config.json"}),
        (".codex-plugin/plugin.json", {**_MANIFEST, "mcpServers": "https://example.invalid/servers.json"}),
    ],
)
def test_unrecognized_manifest_shape_still_fails_closed(tmp_path, run_connector, path, manifest):
    _write(tmp_path, path, manifest)
    _write(tmp_path, ".mcp.json", _TARGET)
    findings, ctx = run_connector("code.filesystem", path=str(tmp_path), use_git=False)
    assert ctx.stats.incomplete
    assert all("plugin_clients" not in f.metadata for f in findings)


@pytest.mark.parametrize("scope", ["separate-roots", "other-plugin", "excluded", "link"])
def test_reference_never_extends_the_walk_or_crosses_plugin_boundaries(tmp_path, run_connector, scope):
    _write(tmp_path, "plugin/.codex-plugin/plugin.json", _MANIFEST)
    _write(tmp_path, "other/.mcp.json", _TARGET)
    config = {"path": str(tmp_path)}
    if scope == "separate-roots":
        config = {"paths": [str(tmp_path / "other"), str(tmp_path / "plugin")]}
    if scope == "excluded":
        _write(tmp_path, "plugin/.mcp.json", _TARGET)
        config["exclude"] = ["plugin/.mcp.json"]
    if scope == "link":
        (tmp_path / "plugin/.mcp.json").symlink_to("../other/.mcp.json")
    findings, ctx = run_connector("code.filesystem", use_git=False, **config)
    assert ctx.stats.incomplete
    assert any("plugin MCP reference" in error for error in ctx.stats.errors)
    assert all("plugin_clients" not in f.metadata for f in findings)


@pytest.mark.parametrize("width", [4, 5, 17, 2048])
def test_csharp_raw_literal_takes_matching_delimiter_width(width):
    delimiter = '"' * width
    payload = (delimiter[:-1] + " demo ") * 6
    source = f"var raw = {delimiter}\n{payload}\n{delimiter};\nDoWork();"
    spans, incomplete = noncode_ranges(source, "dotnet", ".cs")
    assert not incomplete
    assert spans == [(source.index(delimiter), source.index(";"))]


def test_csharp_raw_string_keeps_interpolation_executable():
    source = 'var text = $""""\n"""example""" {Render()}\n"""";'
    spans, incomplete = noncode_ranges(source, "dotnet", ".cs")
    assert not incomplete
    assert any(a <= source.index("example") < b for a, b in spans)
    assert all(not a <= source.index("Render") < b for a, b in spans)


@pytest.mark.parametrize("tail", ['"""', '"""""', ""])
def test_mismatched_csharp_raw_literals_are_incomplete(tail):
    _, incomplete = noncode_ranges('var raw = """"\nsample\n' + tail, "dotnet", ".cs")
    assert incomplete


def test_missing_submodule_explains_exit_three(tmp_path):
    (tmp_path / ".gitmodules").write_text('[submodule "sample"]\n  path = sample\n')
    result = CliRunner().invoke(main, ["code", str(tmp_path), "--format", "json"])
    assert result.exit_code == 3
    assert "submodule" in result.stderr


@pytest.mark.parametrize("dollars", [2, 3, 5, 2048])
@pytest.mark.parametrize("quotes", [3, 4, 5])
def test_csharp_raw_interpolation_counts_the_dollar_prefix(dollars, quotes):
    delimiter = '"' * quotes
    start = "{" * dollars
    end = "}" * dollars
    literal = start[:-1] + "Literal()" + end[:-1]
    call = 'Invoke(new { Field = "}" })'
    source = "$" * dollars + delimiter + "\n" + literal + start + call + end + "\n" + delimiter
    spans, incomplete = noncode_ranges(source, "dotnet", ".cs")
    assert not incomplete
    assert any(a <= source.index("Literal") < b for a, b in spans)
    assert all(not a <= source.index("Invoke") < b for a, b in spans)


def test_csharp_raw_interpolation_can_adjoin_literal_braces():
    source = '$$""""\n{{{Format()}}}\n""""'
    spans, incomplete = noncode_ranges(source, "dotnet", ".cs")
    assert not incomplete
    assert all(not a <= source.index("Format") < b for a, b in spans)


@pytest.mark.parametrize("text", ["{{Call()}", "{{Call()}}}}", "}}", "{{{{Call()}}"])
def test_inconsistent_raw_interpolation_delimiters_are_incomplete(text):
    _, incomplete = noncode_ranges('$$""""\n' + text + '\n""""', "dotnet", ".cs")
    assert incomplete
