"""Provider evidence follows explicit model selectors and qualified model identifiers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from shadowscan.connectors.code import semantic_config
from shadowscan.connectors.code.semantic_config import structured_code_matches
from shadowscan.models import Kind
from shadowscan.signatures import SignatureIndex


def _workflow(*nodes: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": "app",
        "app": {"mode": "workflow"},
        "workflow": {
            "graph": {"nodes": [{"id": str(i), "data": n} for i, n in enumerate(nodes)], "edges": []}
        },
    }


def _llm(name: str, provider: str = "langgenius/openai/openai") -> dict[str, Any]:
    return {"type": "llm", "model": {"name": name, "provider": provider, "mode": "chat"}}


def _providers(index: SignatureIndex, doc: dict[str, Any]) -> set[str]:
    matches = structured_code_matches(index, "export.yaml", yaml.safe_dump(doc))
    return {m.signature_id for m in matches if m.signature.category == "provider"}


@pytest.mark.parametrize("ext", ["yaml", "json"])
def test_model_selectors_are_attributed_to_the_workflow_only(tmp_path: Path, run_connector, ext: str) -> None:
    data = _workflow(
        _llm("anthropic.claude-3-5-sonnet-20240620-v1:0", "bedrock"),
        _llm("gemini-2.5-flash", "google"),
        _llm("deepseek-chat", "deepseek"),
        _llm("gpt-4o"),
        _llm("gpt-4o-mini"),
        {"type": "text", "model": {"name": "command-r-plus", "provider": "cohere"}},
        {**_llm("mistral-large", "mistral"), "disabled": True},
    )
    text = yaml.safe_dump(data) if ext == "yaml" else json.dumps(data)
    (tmp_path / f"export.{ext}").write_text(text, encoding="utf-8")
    findings, ctx = run_connector("code.filesystem", path=str(tmp_path), use_git=False)
    assert not ctx.stats.incomplete
    [flow] = findings
    assert flow.kind == Kind.WORKFLOW
    assert flow.metadata["agent_flow"] is False
    assert set(flow.model_providers) == {
        "provider.aws-bedrock",
        "provider.anthropic",
        "provider.google-gemini",
        "provider.deepseek",
        "provider.openai",
    }
    hits = [e for e in flow.evidence if e.signal.startswith("model:")]
    assert len(hits) == len(flow.model_providers)
    assert all(e.location == f"export.{ext}" and e.weight <= 0.5 for e in hits)


def test_declared_chat_model_and_agent_constant_selector(index: SignatureIndex) -> None:
    chat = {"kind": "app", "app": {"mode": "chat"}, "model_config": {"model": _llm("gpt-4o")["model"]}}
    selector = {"type": "model-selector", "model_type": "llm", "provider": "deepseek", "model": "deepseek-v3"}
    node = {"type": "agent", "agent_parameters": {"model": {"type": "constant", "value": selector}}}
    assert _providers(index, chat) == {"provider.openai"}
    assert _providers(index, _workflow(node)) == {"provider.deepseek"}
    node["agent_parameters"]["model"]["type"] = "variable"
    assert not _providers(index, _workflow(node))


@pytest.mark.parametrize(
    "node",
    [
        {"type": "llm", "description": "gpt-4o", "model": {"provider": "openai"}},
        {"type": "llm", "model": {"name": "gpt-4o"}},
        {"type": "llm", "model": {"name": ["gpt-4o"], "provider": "openai"}},
        {"type": "llm", "model": {"name": "gpt-4o", "provider": {"name": "openai"}}},
        _llm("gpt-4o", "{{provider}}"),
        _llm("gpt-4o-mini.md"),
        _llm("command-line", "cohere"),
        _llm("claude-3-{{suffix}}", "anthropic"),
        _llm("claude-3 for summarizing", "anthropic"),
        _llm("claude-3-" + "x" * 200, "anthropic"),
        _llm("gpt-tokenizer"),
        {**_llm("gpt-4o"), "disabled": "false"},
        {**_llm("gpt-4o"), "type": "tool"},
    ],
)
def test_no_provider_from_non_operational_fields(index: SignatureIndex, node: dict[str, Any]) -> None:
    assert not _providers(index, _workflow(node))


def test_dify_scope_and_multidocument_deduplication(index: SignatureIndex) -> None:
    first = _workflow(_llm("gpt-4o"))
    second = _workflow(_llm("gemini-2.5-flash", "google"))
    text = yaml.safe_dump_all([first, first, second])
    matches = structured_code_matches(index, "export.yml", text)
    assert sorted(m.signature_id for m in matches if m.signature.category == "provider") == [
        "provider.google-gemini",
        "provider.openai",
    ]
    first["workflow"]["graph"]["nodes"][0]["disabled"] = True
    assert not _providers(index, first)
    assert not _providers(index, {"example": second})
    assert not _providers(index, {**second, "kind": "sample"})


def test_new_selectors_do_not_bypass_file_budget(index: SignatureIndex, monkeypatch) -> None:
    monkeypatch.setattr(semantic_config, "MAX_MODEL_LITERALS_PER_FILE", 1)
    text = yaml.safe_dump_all([_workflow(_llm("gpt-4o")), _workflow(_llm("deepseek-chat", "deepseek"))])
    limits: list[str] = []
    hits = structured_code_matches(index, "export.yml", text, limit_errors=limits)
    assert [m.signature_id for m in hits if m.signature.category == "provider"] == ["provider.openai"]
    assert limits == ["Dify model selectors exceed the distinct model budget"]


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("mistral.mistral-large-2407-v1:0", {"provider.aws-bedrock", "provider.mistral"}),
        ("eu.mistral.mistral-small-2402-v1:0", {"provider.aws-bedrock", "provider.mistral"}),
        ("us.deepseek.r1-v1:0", {"provider.aws-bedrock", "provider.deepseek"}),
        ("cohere:command-r-plus", {"provider.cohere"}),
        ("mistral:mistral-large", {"provider.mistral"}),
    ],
)
def test_qualified_provider_literals_in_source(
    tmp_path: Path, run_connector, model: str, expected: set[str]
) -> None:
    (tmp_path / "config.py").write_text(f'MODEL = "{model}"\n', encoding="utf-8")
    [project], ctx = run_connector("code.filesystem", path=str(tmp_path), use_git=False)
    assert not ctx.stats.incomplete
    assert set(project.model_providers) == expected
    assert project.kind == Kind.FRAMEWORK_USAGE


@pytest.mark.parametrize(
    ("model", "provider"),
    [
        ("cohere:command-line", "provider.cohere"),
        ("cohere:command-runner", "provider.cohere"),
        ("mistral:mistral-large.md", "provider.mistral"),
        ("mistral.mistral-large-2407-v1:0.example", "provider.mistral"),
        ("us.deepseek.r1-v1:0-extra", "provider.deepseek"),
        ("custom:cohere:command-r", "provider.cohere"),
    ],
)
def test_qualified_provider_ids_are_whole_literals(index: SignatureIndex, model: str, provider: str) -> None:
    assert provider not in {m.signature_id for m in index.match_model(model)}


def test_mixed_workflow_fixture_preserves_agent_classification(tmp_path: Path, run_connector) -> None:
    fixture = Path(__file__).resolve().parents[1] / "fixtures/code/provider_model_selectors/workflow.yml"
    (tmp_path / "workflow.yml").write_bytes(fixture.read_bytes())
    [agent], ctx = run_connector("code.filesystem", path=str(tmp_path), use_git=False)
    assert not ctx.stats.incomplete
    assert agent.kind == Kind.AGENT
    assert set(agent.model_providers) == {"provider.openai", "provider.anthropic", "provider.aws-bedrock"}
