"""Offline inventory classification. Every row is inert synthetic data."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shadowscan.connectors.runtime.processes import RuntimeProcessConnector, classify_command

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "runtime" / "inventory_entrypoints.jsonl"


@pytest.fixture(autouse=True)
def no_collection(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("offline inventory must never collect processes")

    monkeypatch.setattr(RuntimeProcessConnector, "collect", forbidden)


@pytest.fixture
def inventory(run_connector, tmp_path):
    def scan(*rows):
        source = tmp_path / "inventory.json"
        source.write_text(json.dumps(rows), encoding="utf-8")
        findings, ctx = run_connector("runtime.processes", input=str(source), label="lab")
        assert not ctx.stats.errors and not ctx.stats.skipped
        assert ctx.stats.objects_examined == len(rows)
        return findings, ctx.stats

    return scan


def test_explicit_inventory_products_and_evidence(run_connector):
    findings, ctx = run_connector("runtime.processes", input=str(FIXTURE), label="lab")
    assert not ctx.stats.incomplete and not ctx.stats.errors
    assert ctx.stats.objects_examined == 15
    products = {f.metadata["tool"]: f for f in findings}
    assert len(findings) == len(products)
    assert {tool: f.metadata["pids"] for tool, f in products.items()} == {
        "crewai": [101],
        "langgraph": [102],
        "open-webui": [103],
        "vllm": [104, 114],
        "text-generation-inference": [105],
        "claude-desktop": [106],
        "lm-studio": [107],
        "jan-server": [108],
        "github-copilot": [109, 115],
        "python-model-argument": [110, 111],
        "gemini-cli": [113],
    }
    assert products["github-copilot"].metadata["agent_indicators"] == 1
    assert products["vllm"].model_providers == ["provider.vllm"]
    model = products["python-model-argument"]
    assert model.evidence[0].weight == 0.5
    assert model.metadata["limitations"] and not model.metadata.get("agent_indicators")
    assert not model.model_providers and not model.frameworks
    rendered = json.dumps([f.to_dict() for f in findings])
    for private in ("--model", "gpt-4", "example-private-text", "/private/lab", "local-model", "chat.py"):
        assert private not in rendered


@pytest.mark.parametrize(
    "command",
    [
        "crewai create run",
        "crewai --unknown run",
        "langgraph build",
        "open-webui --version",
        "vllm --help serve",
        "python /tmp/vllm serve",
        "text-generation-launcher --help --model-id example",
        "text-generation-launcher --model-id --help",
        "text-generation-launcher --model-id=",
        "/tmp/claude-desktop",
        "/tmp/lm-studio",
        "python -m jan_server_tools",
        "python -m http.server --model gpt-4o",
        "python -c text chat.py --model gpt-4o",
        "python -Z chat.py --model gpt-4o",
        "python audit.py --model gpt-4o",
        "python inference.py --model gpt-4o-debug",
        "python inference.py --model=gemini-cli",
        "python inference.py --model gpt-4o --model=unknown",
        "python inference.py --unknown --model gpt-4o",
        "python inference.py -- --model gpt-4o",
        "uvicorn agent_api:app --port 8080",
        "node /opt/node_modules/@github/copilot-demo/index.js",
        "node /opt/node_modules/@github/copilot/test.js",
        "node --require /opt/node_modules/@github/copilot/index.js audit.js",
        "node --unknown /opt/node_modules/@github/copilot/index.js",
        "node audit.js @github/copilot",
        "npm install @github/copilot",
        "npx --package @github/copilot demo",
        "npx @github/copilot-test",
    ],
)
def test_unrelated_programs_and_unsupported_syntax_are_ignored(inventory, command):
    findings, stats = inventory({"cmdline": command})
    assert not findings and not stats.incomplete


@pytest.mark.parametrize(
    "argv",
    [
        ["langgraph", "up"],
        ["python", "-I", "/jobs/summarise.py", "--model", "o4-mini"],
        ["python", "inference.py", "--model", "claude-sonnet-4-20250514"],
        ["python", "generate_text.py", "--model=gemini-2.5-pro"],
        ["npm", "exec", "--", "@github/copilot"],
        ["text-generation-launcher", "--model-id", "local-test"],
    ],
)
def test_new_inventory_matches_do_not_change_the_shared_classifier(inventory, argv):
    assert classify_command(None, argv)[0] is None
    findings, stats = inventory({"argv": argv})
    assert len(findings) == 1 and not stats.incomplete
    assert findings[0].metadata["observation_source"] == "process-inventory"


@pytest.mark.parametrize(
    "argv",
    [
        ["crewai", "ru"],
        ["python", "chat.py", "--model", "gpt-4o"],
        ["python", "chat.py", "--model=gpt-4o"],
        ["text-generation-launcher", "--model-id", "example"],
        ["node", "/opt/node_modules/@github/copilot/index.js"],
    ],
)
def test_partial_operands_cannot_identify_products(inventory, argv):
    findings, stats = inventory({"argv": argv, "argv_truncated": True})
    assert not findings and stats.incomplete
    assert "could not be classified" in stats.warnings[0]


def test_gemini_prompts_and_ambiguous_invocations_remain_visible(inventory):
    findings, stats = inventory(
        {"pid": 1, "argv": ["gemini"]},
        {"pid": 2, "argv": ["gemini", "balances"]},
        {"pid": 3, "argv": ["gemini", "-p", "balances", "--account", "example"]},
        {"pid": 4, "argv": ["npx", "@google/gemini-cli", "balances", "--account", "example"]},
        {"pid": 5, "argv": ["gemini", "balances", "--account", "--other"]},
        {"pid": 6, "argv": ["gemini", "balances", "--other", "example"]},
        {"pid": 7, "argv": ["gemini", "orders", "--account=example"]},
        {"pid": 8, "cmdline": "gemini balances --account example", "path": "/bin/gemini-exchange-cli"},
    )
    assert not stats.incomplete
    assert len(findings) == 1 and findings[0].metadata["pids"] == [1, 2, 3, 4, 5, 6]


@pytest.mark.parametrize(
    "row",
    [
        {"argv": ["gemini", "balances", "--account", "sam"], "argv_truncated": True},
        {"cmdline": "gemini balances --account=sam", "argv_truncated": True},
        {"argv": ["gemini", "balances", "--account", "x" * 70_000]},
    ],
)
def test_cut_account_never_suppresses_a_gemini_invocation(inventory, row):
    findings, stats = inventory(row)
    assert not stats.incomplete and stats.warnings
    assert len(findings) == 1 and findings[0].metadata["tool"] == "gemini-cli"
    assert findings[0].metadata["command_lines_truncated"] == 1
