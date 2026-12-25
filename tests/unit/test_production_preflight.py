"""Production policy checks use synthetic local files and no plugin imports."""

from __future__ import annotations

from pathlib import Path

import pytest

from shadowscan.config import ConfigValidationError, ConnectorSpec, ScanConfig
from shadowscan.mcp_registry import McpRegistrySource
from shadowscan.production import validate_production_inputs
from shadowscan.registry import Inventory
from shadowscan.triage import TriageSettings


def _validate(config: ScanConfig, *, destination: str | None = None) -> None:
    inventory = Inventory.load(config.inventory) if config.inventory else None
    validate_production_inputs(config, config.enabled_connectors(), inventory, destination=destination)


@pytest.mark.parametrize("option", ["allow_signature_override", "allow_credential_mixing"])
def test_production_forbids_policy_exceptions_even_on_single_jobs(option: str) -> None:
    config = ScanConfig.from_dict({"connectors": ["cloud.aws"], "options": {option: True}})
    with pytest.raises(ConfigValidationError, match=option):
        _validate(config)


def test_production_disables_external_triage() -> None:
    config = ScanConfig(
        connectors=[ConnectorSpec("cloud.aws")],
        llm_triage=TriageSettings(enabled=True, model="test-model"),
    )
    with pytest.raises(ConfigValidationError, match="llm_triage"):
        _validate(config)


def test_dedicated_plugin_needs_only_its_own_grant_and_no_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_lookup(*args: object, **kwargs: object) -> None:
        pytest.fail("the preflight must never resolve a plugin")

    monkeypatch.setattr("shadowscan.production.get_connector_class", unexpected_lookup)
    grant = "other.reader=package:Reader@reviewed==1.0"
    config = ScanConfig(connectors=[ConnectorSpec("other.reader")], plugins=[grant])
    _validate(config)
    config.plugin_execution = "thread"
    with pytest.raises(ConfigValidationError, match="process"):
        _validate(config)


@pytest.mark.parametrize("grant", ["other.reader", "other.reader=package:Reader"])
def test_plugin_grants_require_distribution_and_version(grant: str) -> None:
    config = ScanConfig(connectors=[ConnectorSpec("other.reader")], plugins=[grant])
    with pytest.raises(ConfigValidationError, match="distribution and version"):
        _validate(config)


@pytest.mark.parametrize(
    ("names", "approvals"),
    [
        (["other.reader"], []),
        (["other.reader"], ["other.different"]),
        (["other.reader"], ["other.reader", "other.different"]),
        (["other.reader", "other.reader"], ["other.reader"]),
        (["other.reader", "other.writer"], ["other.reader", "other.writer"]),
        (["cloud.aws", "other.reader"], ["other.reader"]),
        (["cloud.aws"], ["other.reader"]),
    ],
)
def test_mixed_or_missing_plugin_authority_is_refused(names: list[str], approvals: list[str]) -> None:
    config = ScanConfig(connectors=[ConnectorSpec(name) for name in names], plugins=approvals)
    with pytest.raises(ConfigValidationError, match="plugin") as error:
        _validate(config)
    assert "other." not in str(error.value)


def test_builtin_job_cannot_carry_plugin_env_grants() -> None:
    config = ScanConfig(connectors=[ConnectorSpec("cloud.aws")], plugin_env=["EXAMPLE_TOKEN"])
    with pytest.raises(ConfigValidationError, match="plugin_env"):
        _validate(config)


@pytest.mark.parametrize(
    ("connector", "field"),
    [
        ("code.filesystem", "path"),
        ("code.filesystem", "paths"),
        ("code.filesystem", "input"),
        ("code.github", "input"),
        ("code.gitlab", "input"),
        ("endpoint.inventory", "path"),
        ("gateway.logs", "input"),
    ],
)
def test_loaded_empty_inventory_in_scan_is_refused_even_under_external_glob(
    tmp_path: Path, connector: str, field: str
) -> None:
    source = tmp_path / "private-source"
    repo = source / "project"
    repo.mkdir(parents=True)
    (repo / "approvals.yaml").write_text("agents: []\n")
    other = tmp_path / "another"
    other.mkdir()
    value = [str(other), str(source)] if field == "paths" else str(source)
    config = ScanConfig(
        connectors=[ConnectorSpec(connector, {field: value})],
        inventory=[str(tmp_path / "*" / "project" / "approvals.yaml")],
    )
    with pytest.raises(ConfigValidationError, match="inventory") as error:
        _validate(config)
    assert str(tmp_path) not in str(error.value) and "private-source" not in str(error.value)


def test_checks_paths_and_tuples_in_library_config(tmp_path: Path) -> None:
    config = ScanConfig(connectors=[ConnectorSpec("code.filesystem", {"paths": (str(tmp_path),)})])
    with pytest.raises(ConfigValidationError, match="destination"):
        _validate(config, destination=str(tmp_path / "report.json"))
    config.connectors[0].config = {"path": tmp_path}
    with pytest.raises(ConfigValidationError, match="destination"):
        _validate(config, destination=str(tmp_path / "report.json"))


@pytest.mark.parametrize("field", ["inventory", "signature_dirs", "source", "snapshot", "ca_bundle"])
def test_trusted_policy_stays_outside_the_checkout(tmp_path: Path, field: str) -> None:
    source = tmp_path / "repo"
    source.mkdir()
    path = source / "private-policy.yaml"
    path.write_text("agents: []\n")
    config = ScanConfig(connectors=[ConnectorSpec("code.filesystem", {"path": str(source)})])
    if field == "inventory":
        config.inventory = [str(path)]
    elif field == "signature_dirs":
        config.signature_dirs = [str(source)]
    elif field == "source":
        config.source = str(path)
    elif field == "ca_bundle":
        config.connectors.append(ConnectorSpec("identity.jwt", {"ca_bundle": str(path)}))
    else:
        config.mcp_registries = [McpRegistrySource("reviewed", str(path), "0" * 64)]
    with pytest.raises(ConfigValidationError, match="scanned paths") as error:
        _validate(config)
    assert str(tmp_path) not in str(error.value) and path.name not in str(error.value)


def test_recursive_signature_pack_cannot_include_scanned_tree(tmp_path: Path) -> None:
    source = tmp_path / "repo"
    source.mkdir()
    config = ScanConfig(
        connectors=[ConnectorSpec("code.filesystem", {"path": str(source)})],
        signature_dirs=[str(tmp_path)],
    )
    with pytest.raises(ConfigValidationError, match="signature directories"):
        _validate(config)


def test_skipped_inventory_links_are_refused(tmp_path: Path) -> None:
    folder = tmp_path / "inventory"
    folder.mkdir()
    (folder / "ignored.yaml").symlink_to(tmp_path / "absent")
    config = ScanConfig(connectors=[ConnectorSpec("cloud.aws")], inventory=[str(folder)])
    with pytest.raises(ConfigValidationError, match="skipped symbolic links"):
        _validate(config)


@pytest.mark.parametrize("field", ["root", "policy", "destination"])
def test_preflight_refuses_linked_components_without_echoing_paths(tmp_path: Path, field: str) -> None:
    root = tmp_path / "root"
    root.mkdir()
    link = tmp_path / "private-link"
    link.symlink_to(root, target_is_directory=True)
    config = ScanConfig(connectors=[ConnectorSpec("code.filesystem", {"path": str(root)})])
    destination = None
    if field == "root":
        config.connectors[0].config["path"] = str(link / ".." / "root")
    elif field == "policy":
        config.source = str(link / "config.yaml")
    else:
        destination = str(link / "report.json")
    with pytest.raises(ConfigValidationError, match="symbolic links") as error:
        _validate(config, destination=destination)
    assert str(tmp_path) not in str(error.value) and link.name not in str(error.value)


def test_preflight_checks_selected_roots_and_normalizes_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo-other").mkdir()
    (tmp_path / "repo-other" / "inventory.yaml").write_text("agents: []\n")
    source = ConnectorSpec("code.filesystem", {"path": "repo"})
    config = ScanConfig(
        connectors=[source, ConnectorSpec("code.filesystem", {"path": "repo-other"}, enabled=False)],
        source="config.yaml",
        signature_dirs=["repo-other"],
        inventory=["repo-other/inventory.yaml"],
    )
    _validate(config, destination="repo-other/report.json")
    with pytest.raises(ConfigValidationError, match="destination"):
        _validate(config, destination="repo-other/../repo/report.json")
    assert not (tmp_path / "repo" / "report.json").exists()


def test_ambiguous_posix_root_prefix_is_refused(tmp_path: Path) -> None:
    config = ScanConfig(connectors=[ConnectorSpec("code.filesystem", {"path": str(tmp_path)})])
    with pytest.raises(ConfigValidationError, match="verifiable"):
        _validate(config, destination=f"/{tmp_path}/report.json")


def test_shell_quoted_output_and_config_paths_are_literal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    root = tmp_path / "~"
    root.mkdir()
    config = ScanConfig(connectors=[ConnectorSpec("code.filesystem", {"path": str(root)})])
    with pytest.raises(ConfigValidationError, match="destination"):
        _validate(config, destination="~/report.json")
    config.source = "~/policy.yaml"
    with pytest.raises(ConfigValidationError, match="configuration file"):
        _validate(config)
    config.source = None
    config.signature_dirs = ["~/signatures"]
    with pytest.raises(ConfigValidationError, match="signature directories"):
        _validate(config)
    config.signature_dirs = []
    config.mcp_registries = [McpRegistrySource("reviewed", "~/snapshot.json", "0" * 64)]
    with pytest.raises(ConfigValidationError, match="MCP registry snapshots"):
        _validate(config)


@pytest.mark.parametrize("field", ["destination", "source", "signature_dirs", "inventory", "ca_bundle"])
def test_endpoint_inventory_default_home_blocks_colocated_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    home = tmp_path / "operator-home"
    home.mkdir()
    outside = tmp_path / "external"
    outside.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    policy_file = home / "private-policy.yaml"
    policy_file.write_text("agents: []\n")
    config = ScanConfig(connectors=[ConnectorSpec("endpoint.inventory")])
    destination: str | None = str(outside / "report.json")
    if field == "destination":
        destination = str(home / "report.json")
    elif field == "source":
        config.source = str(policy_file)
    elif field == "signature_dirs":
        config.signature_dirs = [str(home / "signatures")]
    elif field == "inventory":
        config.inventory = [str(policy_file)]
    else:
        config.connectors.append(ConnectorSpec("identity.jwt", {"ca_bundle": str(policy_file)}))
    with pytest.raises(ConfigValidationError, match="scanned paths") as error:
        _validate(config, destination=destination)
    assert str(tmp_path) not in str(error.value) and home.name not in str(error.value)


def test_endpoint_inventory_default_home_allows_external_policy_and_offline_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    outside = tmp_path / "outside"
    home.mkdir()
    outside.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    (outside / "approvals.yaml").write_text("agents: []\n")
    config = ScanConfig(
        connectors=[ConnectorSpec("endpoint.inventory")],
        source=str(outside / "scan.yaml"),
        inventory=[str(outside / "approvals.yaml")],
    )
    _validate(config, destination=str(outside / "report.json"))
    # Offline input replaces live home collection, so a report in home is allowed when input is elsewhere.
    export = outside / "endpoint.json"
    export.write_text("[]\n")
    offline = ScanConfig(connectors=[ConnectorSpec("endpoint.inventory", {"input": str(export)})])
    _validate(offline, destination=str(home / "report.json"))


@pytest.mark.parametrize(
    "options",
    [
        {"path": "/a", "paths": ["/b"]},
        {"paths": []},
        {"paths": [""]},
        {"paths": [123]},
        {"path": ""},
        {"path": "   "},
        {"path": 123},
    ],
)
def test_endpoint_inventory_rejects_malformed_paths_in_production_preflight(
    options: dict[str, object],
) -> None:
    config = ScanConfig(connectors=[ConnectorSpec("endpoint.inventory", options)])
    with pytest.raises(ConfigValidationError, match="endpoint.inventory"):
        _validate(config)
