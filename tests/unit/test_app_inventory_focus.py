"""Offline controls for inventory scope, weak signals and independent identity evidence."""

from __future__ import annotations

import json

import pytest

from shadowscan.api import ScanConfig, scan
from shadowscan.comparison import compare_reports
from shadowscan.config import ConfigValidationError
from shadowscan.models import Kind


def _export(tmp_path, records):
    path = tmp_path / "export.json"
    path.write_text(json.dumps(records), encoding="utf-8")
    return str(path)


def test_slack_focus_is_opt_in_and_preserves_independent_evidence(fixtures, run_connector):
    path = str(fixtures / "saas" / "slack_focus.json")
    broad, broad_ctx = run_connector("saas.slack", input=path)
    focused, focused_ctx = run_connector("saas.slack", input=path, ai_focused=True)
    assert not broad_ctx.stats.incomplete and not focused_ctx.stats.incomplete
    assert {f.resource for f in broad} == {f"slack:app:A{i}" for i in range(1, 11)}
    by_id = {f.metadata["app_id"]: f for f in focused}
    assert set(by_id) == {f"A{i}" for i in range(3, 11)}
    assert "policy.privileged-scopes" in by_id["A4"].tags
    assert "identity-app.meeting-notetakers" in by_id["A5"].frameworks
    assert "pending-request" in by_id["A7"].tags
    assert by_id["A8"].metadata["status"] == "restricted"
    for key in ("A3", "A6", "A10"):
        assert by_id[key].confidence <= 0.35
        assert by_id[key].frameworks == [] and by_id[key].model_providers == []


def test_slack_focus_prevents_cross_scope_resolutions(fixtures):
    def report(**options):
        spec = {"name": "saas.slack", "input": str(fixtures / "saas" / "slack_focus.json"), **options}
        result = scan(ScanConfig.from_dict({"connectors": [spec]}))
        assert result.complete
        return result.to_dict()

    broad, focused = report(), report(ai_focused=True)
    assert compare_reports(focused, report(ai_focused="true"))["comparable"]
    for inventory in (broad, report(ai_focused="false")):
        diff = compare_reports(inventory, focused)
        assert not diff["comparable"] and diff["resolved"] == []
        assert {item["resource"] for item in diff["unknown"]} == {"slack:app:A1", "slack:app:A2"}


@pytest.mark.parametrize("invalid", ["yes", 1, None])
def test_slack_focus_requires_boolean_config(invalid):
    with pytest.raises(ConfigValidationError, match="ai_focused"):
        ScanConfig.from_dict({"connectors": [{"name": "saas.slack", "ai_focused": invalid}]})


def test_slack_focus_cannot_hide_malformed_records(run_connector, tmp_path):
    records = [
        {"_kind": "approved_app", "app": {"id": "A1", "name": "Desk"}, "scopes": ["chat:write", {}]},
        {"_kind": "approved_app", "app": {"id": "A2", "name": "Upload"}, "scopes": ["files:write"]},
    ]
    findings, ctx = run_connector(
        "saas.slack", team_id="T1", input=_export(tmp_path, records), ai_focused=True
    )
    assert ctx.stats.incomplete
    assert [f.resource for f in findings] == ["slack:app:A2"]


def test_github_ai_slug_matches_only_distinct_words(fixtures, run_connector):
    findings, ctx = run_connector("saas.github-apps", input=str(fixtures / "saas" / "github_slug_words.json"))
    assert not ctx.stats.incomplete
    assert {f.metadata["app_slug"] for f in findings} == {"design-AI", "ai_checklist", "docs-ai-checker"}
    for finding in findings:
        assert finding.kind == Kind.BOT_APP and "ai-name-hint" in finding.tags
        assert finding.confidence <= 0.35 and not finding.frameworks and not finding.model_providers
        assert any(e.signal == "github:ai-slug" for e in finding.evidence)


@pytest.fixture
def principal(fixtures):
    return json.loads((fixtures / "identity" / "entra_blueprint_hint.json").read_text(encoding="utf-8"))[0]


def test_entra_projected_blueprint_is_provisional_and_tag_alone_is_ignored(fixtures, run_connector):
    findings, ctx = run_connector(
        "identity.entra", input=str(fixtures / "identity" / "entra_blueprint_hint.json")
    )
    assert not ctx.stats.incomplete
    assert [f.resource for f in findings] == ["entra:sp:projected"]
    finding = findings[0]
    assert finding.kind == Kind.SERVICE_IDENTITY and finding.confidence <= 0.35
    assert "agent-blueprint-hint" in finding.tags and "entra-agent-identity" not in finding.tags
    assert "agent_identity" not in finding.metadata and "registry_bound" not in finding.metadata
    assert finding.metadata["agent_identity_blueprint_hint"] == "14be20eb-b3e8-40b1-bca1-1a742090da47"


@pytest.mark.parametrize("invalid", [True, [], "invalid", "00000000-0000-0000-0000-000000000000"])
def test_malformed_projection_keeps_independent_grants(tmp_path, run_connector, principal, invalid):
    records = [
        {**principal, "agentIdentityBlueprintId": invalid},
        {"_kind": "oauth2PermissionGrant", "clientId": "projected", "scope": "Mail.Read"},
    ]
    findings, ctx = run_connector("identity.entra", input=_export(tmp_path, records))
    assert ctx.stats.incomplete
    assert ctx.stats.incomplete_reasons["unparsed-input"] >= 1
    assert [f.resource for f in findings] == ["entra:sp:projected"]
    assert "Mail.Read" in findings[0].permissions and "agent-blueprint-hint" not in findings[0].tags


def test_projected_blueprint_cannot_supply_agent_registry_binding(tmp_path, run_connector, principal):
    package = {
        "_kind": "copilotPackage",
        "id": "package",
        "displayName": "Staffing",
        "type": "custom",
        "agentIdentityId": "projected",
        "isBlocked": False,
        "requestStatus": "approved",
    }
    identity = {
        "_kind": "agentIdentity",
        "id": "projected",
        "agentIdentityBlueprintId": principal["agentIdentityBlueprintId"].lower(),
    }

    def run(*records):
        findings, ctx = run_connector(
            "identity.entra", input=_export(tmp_path, [principal, package, *records]), tenant_id="tenant"
        )
        by = {f.resource: f for f in findings}
        bindings = by["entra:copilot-package:package"].metadata["registry_record"]["bindings"]
        return by, bindings, ctx.stats.incomplete

    by, bindings, _ = run()
    assert bindings == [] and "registry_bound" not in by["entra:sp:projected"].metadata
    by, bindings, incomplete = run(identity)
    assert not incomplete and bindings
    verified = by["entra:sp:projected"]
    assert verified.metadata["agent_identity"] and "agent-blueprint-hint" not in verified.tags
    by, bindings, incomplete = run({**identity, "agentIdentityBlueprintId": "another-blueprint"})
    assert incomplete and not bindings
    assert by["entra:unresolved-principal:projected"].metadata["identity_unresolved"]


def test_untyped_graph_records_preserve_identity_and_grants(fixtures, tmp_path, run_connector):
    path = fixtures / "identity" / "entra_graph.json"
    records = json.loads(path.read_text(encoding="utf-8"))
    for record in records:
        record.pop("_kind")

    def inventory(source, *, incomplete=False):
        findings, ctx = run_connector("identity.entra", input=str(source), tenant_id="tenant")
        assert ctx.stats.incomplete is incomplete
        return {f.id: (f.kind, f.resource, f.permissions, f.metadata) for f in findings}

    expected = inventory(path)
    assert expected and inventory(_export(tmp_path, records)) == expected
    records.append({"id": "unknown-shape"})
    assert inventory(_export(tmp_path, records), incomplete=True) == expected
