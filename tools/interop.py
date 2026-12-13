"""Compare a pinned SymBiote 1.2.0 repository inventory with one endpoint.mcp report.

Offline, read-only and deliberately independent of the approval inventory. Only
compare the named tool definitions. Neither file authenticates a server or user.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any, NamedTuple

from shadowscan.comparison import (
    _complete,
    _identity_attested,
    _scope_digest,
    _summary_matches_findings,
    load_report_with_digest,
)
from shadowscan.connectors.endpoint.runtime import _MAX_TOOLS
from shadowscan.tool_pins import FINGERPRINT_KEY, FINGERPRINT_PROFILE
from shadowscan.utils.files import read_policy_bytes
from shadowscan.utils.safe_json import strict_json_loads

SCHEMA = "shadowscan.symbiote-tool-comparison/v1"
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
Key = tuple[str, str]


class Definition(NamedTuple):
    position: int
    digest: str


class Incomparable(ValueError):
    """Fixed diagnostics only. No names, paths, descriptions or exception text."""


def _mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Incomparable("invalid-object")
    return value


def _name(value: Any) -> str:
    # Origins, redacted identifiers and qualified paths cannot be used as exact server names.
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise Incomparable("unsupported-name")
    return value


def _definition(index: int, profile: Any, digest: Any) -> Definition:
    if profile != FINGERPRINT_PROFILE or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise Incomparable("unverifiable-fingerprint")
    return Definition(index, digest)


def _components(doc: dict[str, Any]) -> dict[str, tuple[int, dict[str, Any]]]:
    metadata = _mapping(doc.get("metadata"))
    coverage = _mapping(metadata.get("completeness"))
    completed = coverage.get("collectors_completed")
    if (
        not isinstance(completed, list)
        or "mcp" not in completed
        or metadata.get("tool_name") != "nexus-symbiote"
        or metadata.get("spec_version") != "1.2.0"
        or coverage.get("scope") != "repository"
        or coverage.get("scan_failures") != []
        or _mapping(coverage.get("scanner_status")).get("mcp") != "complete"
    ):
        raise Incomparable("unsupported-or-incomplete-native-inventory")
    components = doc.get("components")
    if not isinstance(components, list) or len(components) > 10_000:
        raise Incomparable("invalid-components")
    result = {}
    for index, item in enumerate(components):
        ref = _mapping(item).get("bom_ref")
        if (
            not isinstance(ref, str)
            or not ref
            or ref in result
            or not isinstance(item.get("component_type"), str)
        ):
            raise Incomparable("invalid-component-reference")
        result[ref] = (index, item)
    return result


def _bindings(doc: dict[str, Any]) -> set[Key]:
    """The component references and provides-tool edges must agree in both directions."""
    edges = doc.get("dependencies")
    if not isinstance(edges, list):
        raise Incomparable("invalid-dependencies")
    bindings: set[Key] = set()
    for edge in edges:
        if _mapping(edge).get("relationship") != "provides-tool":
            continue
        server, tool = edge.get("source_ref"), edge.get("target_ref")
        if not isinstance(server, str) or not isinstance(tool, str) or (server, tool) in bindings:
            raise Incomparable("invalid-tool-dependency")
        bindings.add((server, tool))
    return bindings


def _baseline(doc: dict[str, Any]) -> dict[Key, Definition]:
    components = _components(doc)
    bindings = _bindings(doc)
    pins: dict[Key, Definition] = {}
    referenced: set[str] = set()
    servers: set[str] = set()
    for ref, (_, server) in components.items():
        if server.get("component_type") != "mcp-server":
            continue
        name = _name(server.get("name"))
        refs = server.get("tool_refs")
        count = server.get("tool_count")
        if (
            name in servers
            or not isinstance(refs, list)
            or type(count) is not int
            or count != len(refs)
            or not refs
            or len(pins) + count > _MAX_TOOLS
            or _mapping(server.get("properties")).get("collection_mode") != "static-config"
        ):
            raise Incomparable("ambiguous-or-incomplete-server")
        servers.add(name)
        for tool_ref in refs:
            if not isinstance(tool_ref, str) or tool_ref not in components or tool_ref in referenced:
                raise Incomparable("invalid-tool-reference")
            referenced.add(tool_ref)
            index, tool = components[tool_ref]
            key = (name, _name(tool.get("name")))
            properties = _mapping(tool.get("properties"))
            if (
                tool.get("component_type") != "tool"
                or tool.get("mcp_server_ref") != ref
                or properties.get("collection_mode") != "static-config"
                or properties.get("definition_hash_subject") != "original-declared-descriptor"
                or (ref, tool_ref) not in bindings
                or key in pins
            ):
                raise Incomparable("ambiguous-tool-binding")
            bindings.remove((ref, tool_ref))
            pins[key] = _definition(index, tool.get("definition_hash_version"), tool.get("definition_hash"))
    if (
        bindings
        or not pins
        or any(r not in referenced and c.get("component_type") == "tool" for r, (_, c) in components.items())
    ):
        raise Incomparable("missing-or-unbound-tools")
    return pins


def _check_coverage(report: dict[str, Any]) -> None:
    if (
        not _complete(report)
        or not _identity_attested(report)
        or not _scope_digest(report)
        or not _summary_matches_findings(report)
        or report["summary"].get("status") != "complete"
        or report["summary"].get("incomplete_reasons") != {}
        or any(
            type(report["summary"].get(k)) is not int or report["summary"][k]
            for k in ("errors", "declared_omissions", "tolerated_gaps")
        )
        or len(report["stats"]) != 1
    ):
        raise Incomparable("incomplete-report")
    stat = report["stats"][0]
    count = stat.get("findings")
    if (
        stat.get("name") != "endpoint.mcp"
        or stat.get("connector") != "endpoint.mcp"
        or stat.get("warnings") != []
        or stat.get("declared_omissions") != 0
        or stat.get("coverage") is not None
        or stat.get("incomplete_reasons") != {}
        or type(count) is not int
        or count != len(report["findings"])
        or count > _MAX_TOOLS
    ):
        raise Incomparable("expected-unfiltered-endpoint-mcp-report")


def _observations(report: dict[str, Any]) -> dict[Key, Definition]:
    _check_coverage(report)
    result = {}
    for index, item in enumerate(report["findings"]):
        metadata = _mapping(item.get("metadata"))
        key = (_name(metadata.get("server")), _name(metadata.get("tool")))
        if (
            item.get("surface") != "endpoint"
            or item.get("connector") != "endpoint.mcp"
            or item.get("resource_type") != "mcp-tool"
            or item.get("identity_discriminator") != "mcp-tool"
            or item.get("provider") != "mcp"
            or item.get("kind") != "mcp-server"
            or item.get("resource") != "/".join(key)
            or key in result
        ):
            raise Incomparable("ambiguous-observation")
        observed = _mapping(metadata.get(FINGERPRINT_KEY))
        result[key] = _definition(index, observed.get("profile"), observed.get("digest"))
    return result


def compare(native: Path, report: Path, expected_sha256: str) -> tuple[int, dict[str, Any]]:
    """Return a status and zero-based indexes into the two exact files, without echoing input text."""
    raw = read_policy_bytes(native)
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise Incomparable("baseline-digest-mismatch")
    pins = _baseline(_mapping(strict_json_loads(raw.decode("utf-8"))))
    document, digest = load_report_with_digest(report)
    observed = _observations(document)
    missing = sorted(pins[k].position for k in pins.keys() - observed.keys())
    added = sorted(observed[k].position for k in observed.keys() - pins.keys())
    common = pins.keys() & observed.keys()
    changed = sorted(observed[k].position for k in common if pins[k].digest != observed[k].digest)
    # A missing observation cannot establish removal. Keep confirmed changes even then.
    code = 3 if missing else 2 if added or changed else 0
    return code, {
        "schema": SCHEMA,
        "status": {0: "match", 2: "drift", 3: "incomplete"}[code],
        "baseline_sha256": expected_sha256,
        "report_sha256": digest,
        "profile": FINGERPRINT_PROFILE,
        "matched": len(common) - len(changed),
        "changed_findings": changed,
        "added_findings": added,
        "unobserved_components": missing,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("native", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--baseline-sha256", required=True, help="reviewed file SHA-256, lowercase hex")
    args = parser.parse_args(argv)
    try:
        code, result = compare(args.native, args.report, args.baseline_sha256)
    except Incomparable as exc:
        code, result = 3, {"schema": SCHEMA, "status": "incomplete", "reason": str(exc)}
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        code, result = 3, {"schema": SCHEMA, "status": "incomplete", "reason": "invalid-or-unreadable-input"}
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
