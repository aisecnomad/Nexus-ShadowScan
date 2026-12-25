"""Opt-in checks for production scans, from job selection through publication."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from shadowscan.config import ConfigValidationError, ConnectorSpec, ProductionPolicy, ScanConfig, plugin_names
from shadowscan.connectors import builtin_connector_names, get_connector_class
from shadowscan.coverage import coverage_incomplete, tolerated_gap_entries, validate_coverage_summary
from shadowscan.models import ScanStats, now_iso
from shadowscan.registry import Inventory
from shadowscan.utils.output import check_new_private_output


def _location(raw: str | Path, *, expand_user: bool = True) -> Path:
    """Compare absolute paths without dereferencing links or expanding globs."""
    try:
        literal = Path(raw)
        path = (literal.expanduser() if expand_user else literal).absolute()
        # Inspect from the top down before normalising '..'. This is a placement
        # check only. Confined reads and an immutable checkout remain necessary.
        if path.anchor == "//":
            # POSIX leaves this prefix implementation-defined.
            raise ValueError
        for component in (*reversed(path.parents), path):
            if component.is_symlink():
                raise ValueError
        return Path(os.path.abspath(path))
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ConfigValidationError(
            "production requires verifiable scan and policy paths without symbolic links"
        ) from None


def _endpoint_inventory_inputs(config: dict[str, object]) -> Iterator[Path]:
    """Match ``EndpointInventoryConnector`` root resolution, including its default ``Path.home()``."""
    paths = config.get("paths")
    path = config.get("path")
    if paths is not None and path is not None:
        raise ConfigValidationError("production requires endpoint.inventory to set either path or paths")
    if paths is not None:
        if (
            not isinstance(paths, list)
            or not paths
            or not all(isinstance(entry, str) and entry.strip() for entry in paths)
        ):
            raise ConfigValidationError("production requires endpoint.inventory paths to be a non-empty list")
        for entry in paths:
            yield _location(entry)
        return
    if path is not None:
        if not isinstance(path, str) or not path.strip():
            raise ConfigValidationError("production requires endpoint.inventory path to be a directory")
        yield _location(path)
        return
    try:
        home = Path.home()
    except RuntimeError:
        raise ConfigValidationError(
            "production requires verifiable scan and policy paths without symbolic links"
        ) from None
    yield _location(home)


def _local_inputs(spec: ConnectorSpec) -> Iterator[Path]:
    """Use only built-in path declarations, without looking up any plugin."""
    source = spec.config.get("input")
    if source:
        # Offline input can be a single export, a directory of exports, a
        # filesystem root or a directory of provider clones.
        yield _location(source)
        return
    if spec.name == "code.filesystem":
        # Library callers can supply Path objects and tuples as well as YAML
        # strings and lists. Include both forms when checking local placement.
        paths = spec.config.get("paths")
        if isinstance(paths, (tuple, list)) and paths:
            for path in paths:
                yield _location(path)
        elif path := spec.config.get("path"):
            yield _location(path)
        return
    if spec.name == "endpoint.inventory":
        yield from _endpoint_inventory_inputs(spec.config)
        return
    for root in get_connector_class(spec.name).scanned_local_paths(spec.config):
        yield _location(root)


def _check_placement(
    config: ScanConfig, specs: list[ConnectorSpec], inventory: Inventory | None, destination: str | None
) -> None:
    roots = {root for spec in specs for root in _local_inputs(spec)}
    if not roots:
        return

    def check(raw: str, kind: str, *, recursive: bool = False, expand_user: bool = True) -> None:
        path = _location(raw, expand_user=expand_user)
        if path in roots or any(parent in roots for parent in path.parents):
            raise ConfigValidationError(f"production requires {kind} outside scanned paths")
        # A recursive directory containing a checkout could pick up new
        # policy files there, even when the directory itself is external.
        if recursive and any(root.is_relative_to(path) for root in roots):
            raise ConfigValidationError(f"production requires {kind} separate from scanned paths")

    if destination is not None:
        check(destination, "the report destination", expand_user=False)
    if config.source is not None:
        check(config.source, "the configuration file", expand_user=False)
    for directory in config.signature_dirs:
        check(directory, "signature directories", recursive=True, expand_user=False)
    for catalog in config.mcp_registries:
        check(catalog.snapshot, "MCP registry snapshots", expand_user=False)
    for spec in specs:
        for key in ("ca_bundle", "credentials_file", "service_account_file", "config_file", "token_file"):
            if location := spec.config.get(key):
                check(location, "credential and trust files")
    for path in config.inventory:
        check(path, "inventory", recursive=True)
    # Use the loader's actual file list, including glob matches and empty
    # inventories. Re-expanding the pattern could inspect a different set.
    if inventory is not None:
        for source in inventory.sources:
            check(source, "inventory")


def validate_production_inputs(
    config: ScanConfig,
    specs: list[ConnectorSpec],
    inventory: Inventory | None,
    *,
    destination: str | None = None,
) -> None:
    """Check the validated options and selected jobs without importing plugins."""
    if config.allow_credential_mixing:
        raise ConfigValidationError("production forbids allow_credential_mixing")
    if config.allow_signature_override:
        raise ConfigValidationError("production forbids allow_signature_override")
    if config.llm_triage.enabled:
        raise ConfigValidationError("production requires llm_triage.enabled to be false")
    if inventory is not None and inventory.skipped_links:
        raise ConfigValidationError("production requires an inventory without skipped symbolic links")

    builtins = builtin_connector_names()
    plugins = [spec for spec in specs if spec.name not in builtins]
    if plugins:
        if len(specs) != 1 or plugin_names(config.plugins) != {plugins[0].name}:
            raise ConfigValidationError("production requires one approved plugin in a dedicated scan")
        # validate_plugins has already checked the grammar. Only the optional
        # distribution and version suffix can contain a double equals sign.
        if "==" not in config.plugins[0]:
            raise ConfigValidationError("production requires a plugin target, distribution and version pin")
        if config.plugin_execution != "process":
            raise ConfigValidationError("production requires plugin_execution to be process")
        # Plugins own their configuration schema and local input declarations.
        # An operator must restrict the worker's mounts and credentials.
        return

    if config.plugins or config.plugin_env:
        raise ConfigValidationError("production built-in scans cannot include plugin approvals or plugin_env")
    _check_placement(config, specs, inventory, destination)


def _check_source_scope(spec: ConnectorSpec) -> None:
    """Keep a connector-local choice from relaxing the scan's zero budget."""
    if spec.name not in {"code.filesystem", "code.github", "code.gitlab"}:
        return
    options = spec.config
    if options.get("max_coverage_gap") not in (None, 0):
        raise ConfigValidationError("production requires a zero connector coverage gap")
    if options.get("profile") == "ci" or any(
        options.get(key)
        for key in ("staged", "diff_base", "triage", "include", "exclude", "oversize_skip_globs")
    ):
        raise ConfigValidationError("production forbids subset scans and the CI omission profile")


def _check_instances(specs: list[ConnectorSpec], policy: ProductionPolicy) -> None:
    # Preserve order (it determines merge precedence) and bind labels to names.
    # A label alone cannot identify which implementation will run.
    actual = tuple(s.name if s.label is None else f"{s.name}={s.label}" for s in specs)
    if actual != policy.expected_connectors:
        raise ConfigValidationError("production connector list differs from --expect-connector")
    if any("=" in s.name or s.config.get("label", s.label) != s.label for s in specs):
        raise ConfigValidationError("production requires unambiguous names and matching instance labels")
    if len({s.id for s in specs}) != len(specs) or any(s.id.partition(".")[0] == "engine" for s in specs):
        raise ConfigValidationError("production requires distinct connector IDs outside the engine namespace")


def validate_production_jobs(
    config: ScanConfig, specs: list[ConnectorSpec], inventory: Inventory | None
) -> None:
    """Validate against the operator's list before constructing any worker."""
    policy = config.production
    if policy is None:
        return
    if not isinstance(policy, ProductionPolicy) or not policy.destination:
        raise ConfigValidationError("production requires an independent policy and output destination")
    if not specs or len(specs) != len(config.connectors):
        raise ConfigValidationError("production requires every configured connector to run")
    _check_instances(specs, policy)
    if not config.fail_on or config.min_confidence or config.max_coverage_gap:
        raise ConfigValidationError(
            "production requires a risk threshold, no confidence filter and zero gaps"
        )
    if config.incremental or config.dump_records:
        raise ConfigValidationError("production forbids incremental reuse and record exports")
    for spec in specs:
        _check_source_scope(spec)
    validate_production_inputs(config, specs, inventory, destination=policy.destination)
    try:
        check_new_private_output(policy.destination)
    except (OSError, ValueError):
        raise ConfigValidationError(
            "production requires a new output file in an existing owner-only directory (mode 0700)"
        ) from None


def _missing_evidence(stat: ScanStats) -> bool:
    """A complete result can still declare omissions or a tolerated gap."""
    if stat.cached or stat.declared_omissions or stat.declared_paths or stat.incomplete_reasons:
        return True
    try:
        ledger = validate_coverage_summary(stat.coverage)
    except ValueError:
        return True
    return bool(
        ledger
        and (
            ledger["gaps"]
            or ledger["gap_entries"]
            or ledger["weighted_gap_entries"]
            or ledger["details"]
            or ledger.get("details_truncated")
            or tolerated_gap_entries(ledger)
            or coverage_incomplete(ledger)
        )
    )


def enforce_production_result(
    config: ScanConfig,
    specs: list[ConnectorSpec],
    stats: list[ScanStats],
    scope: dict[str, object],
    started_at: str,
) -> None:
    """Preserve partial observations but make every consumer see incomplete status."""
    if config.production is None:
        return
    scope["production_policy"] = {
        "schema": "shadowscan.production/v1",
        "expected_instances": len(specs),
        "fail_on": config.fail_on,
    }
    actual = [(st.name, st.connector) for st in stats if st.name is not None]
    errors = []
    if scope.get("not_run") or actual != [(spec.name, spec.id) for spec in specs]:
        errors.append("production: missing or unexpected connector results")
    if any(st.connector == "engine.inventory" and st.warnings for st in stats):
        errors.append("production: resolve inventory approval warnings")
    # Preserve precise connector reasons for work already marked incomplete.
    if any(_missing_evidence(st) for st in stats if not (st.incomplete or st.skipped or st.errors)):
        errors.append("production: review cached results, coverage gaps and declared omissions")
    if errors:
        stats.append(
            ScanStats(
                connector="engine.production",
                started_at=started_at,
                finished_at=now_iso(),
                incomplete=True,
                incomplete_reasons={"unscanned-input": 1},
                errors=errors,
            )
        )
