"""Stateless code-match filtering, model-literal, MCP-config, and inventory helpers for ``file_scan``."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import yaml

from shadowscan.connectors.code.mcp_config import json_readings_declare_mcp
from shadowscan.connectors.code.model_artifacts import ArtifactInspection
from shadowscan.connectors.code.model_identifiers import (
    _MODEL_KEY_VALUE_RE,
    _MODEL_QUOTED_RE,
    _MODEL_ROUTE_PREFIXES,
    _MODEL_STEMS,
    MAX_MODEL_LITERAL_OCCURRENCES,
    MAX_MODEL_LITERALS_PER_FILE,
    MAX_MODEL_MATCHES_PER_SIGNATURE,
    _has_model_stem,
    _model_lookalike,
)
from shadowscan.connectors.code.scan_records import (
    _DEDICATED_MCP_CONFIG_NAMES,
    _MCP_TRANSPORTS,
    FindingBase,
    _bundled_signature,
    _document_declares_mcp,
    _names_mcp_key,
    _SourceFile,
)
from shadowscan.connectors.code.semantic_config import bounded_metadata as _clip
from shadowscan.connectors.code.source_identity import named_construction_spans
from shadowscan.connectors.code.source_text import _YAML_SUFFIXES, _within
from shadowscan.connectors.code.tool_attribution import ToolRegions
from shadowscan.connectors.code.walk import (
    _MCP_STRUCTURE_SUFFIXES,
    MCP_CONFIG_NAMES,
    _may_declare_mcp,
    _note_unread_settings,
)
from shadowscan.connectors.posture import (
    CLIENT_SIGNATURES,
    approval_settings,
    canonical_settings_path,
    posture_client,
)
from shadowscan.connectors.posture import assess as assess_posture
from shadowscan.connectors.posture import parseable as posture_parseable
from shadowscan.models import Evidence, Finding, Kind
from shadowscan.signatures import Match, SignatureIndex
from shadowscan.signatures.matcher import _finditer
from shadowscan.utils.git import LFS_POINTER_PREFIX
from shadowscan.utils.jsonc import load_json_lenient as _load_json_lenient
from shadowscan.utils.redaction import sanitize, sanitize_text
from shadowscan.utils.safe_yaml import strict_bounded_safe_load
from shadowscan.utils.text import line_counter, truncate

from .lockfiles import LockInventory
from .manifests import Artifact

# Registered MCP tool names retained per project.
_MAX_MCP_TOOLS = 200
# A notebook's binary output values are read for credentials in windows this long,
# overlapping by more than any credential's length.
_CREDENTIAL_WINDOW = 4096
_CREDENTIAL_OVERLAP = 256
# Server constructions listed under metadata.mcp_server; the capability does not
# depend on the list, so the bound is disclosed on the finding, not a coverage gap.
_MAX_MCP_SERVER_CONSTRUCTIONS = 50
# Server idioms that register tools or run a server rather than construct one.
_MCP_REGISTRATION_RE = re.compile(
    r"\A@|\.(?:tool|registerTool|list_tools|call_tool|run)\s*\(|\A\[McpServerTool"
)
# An import of an MCP SDK's server module (Python or JavaScript).
_MCP_SERVER_IMPORT_RE = re.compile(
    r"\bmcp\.server\b|\bfastmcp\b|@modelcontextprotocol/sdk/server\b|[\"']mcp-framework[\"']"
)
# Detection-rule pack paths listed in a project finding's metadata.
_MAX_LISTED_RULE_FILES = 20
# A container image that runs a CI job is a mention of that product at this
# share of the image signal's weight; a deployed image keeps full weight.
CI_IMAGE_WEIGHT_SCALE = 0.3

# The first line of a Git LFS pointer file (at most LFS_POINTER_MAX_BYTES long).
_LFS_POINTER_TEXT = LFS_POINTER_PREFIX.decode("ascii")

# Files that may be manifests whatever their name: IaC, compose, CI and deployment templates.
_MANIFEST_EXTENSIONS = frozenset({".tf", ".bicep", ".yml", ".yaml", ".json", ".hcl"})
# XML-based files whose comments are masked before content matching.
_XML_EXTENSIONS = frozenset({".xml", ".props", ".targets", ".csproj", ".fsproj", ".vbproj"})
# Structured files whose platform matches can describe an exported workflow.
_WORKFLOW_EXTENSIONS = frozenset({".json", ".yaml", ".yml"})

# Categories whose evidence shows that a file itself talks to a model.
_LLM_CATEGORIES = frozenset({"provider", "framework", "protocol", "platform", "cloud-service"})
# Signatures that are only meaningful when the same file also invokes an LLM.
_COLOCATED_SIGNATURES = frozenset({"heuristic.llm-command-execution"})
_IAC_MODEL_RE = re.compile(
    r"""(?i)\b(?:foundation_?model(?:_?(?:id|arn))?|model_?id|model_?name|model)\b"""
    r"""["']?\s*[:=]\s*["']([A-Za-z0-9][A-Za-z0-9._:/@-]{2,199})["']"""
)
_IAC_EXTENSIONS = frozenset({".tf", ".hcl", ".bicep", ".json", ".yaml", ".yml"})

_MAX_CARD_FILES = 200
_MAX_AGENT_DEFINITIONS = 50
_WORKFLOW_FILE = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$")

_TOOL_HEURISTIC_SIGNATURES = frozenset(
    {
        "heuristic.tool-use",
        "heuristic.code-execution",
        "heuristic.llm-command-execution",
    }
)
_LEXICAL_PROTOCOL_SIGNATURES = frozenset(
    {
        "protocol.openai-function-calling",
        "heuristic.function-call-branch",
        "heuristic.named-tool-lookup",
        "heuristic.function-call-result",
    }
)


def build_artifact_finding(
    base: FindingBase,
    label: str,
    root: Path,
    rel: str,
    result: ArtifactInspection,
) -> Finding:
    """Construct an inventory finding for an inspected model or binary artifact."""
    kind = Kind.INFRA if result.format == "pyinstaller" else Kind.LOCAL_MODEL
    finding = base(
        label,
        root,
        rel,
        kind,
        f"{result.format} artifact inventory: {rel}",
        "binary-artifact",
    )
    finding.metadata["artifact_inventory"] = {
        "format": result.format,
        **result.metadata,
        "limitations": result.limitations,
    }
    finding.add_tag("artifact-inventory-only")
    finding.add_evidence(
        Evidence(
            signal=f"artifact-format:{result.format}",
            description="Bounded file-format metadata observed; execution is unobserved",
            location=rel,
            weight=0.4,
        )
    )
    finding.recompute_confidence()
    return finding


def build_lockfile_finding(
    index: SignatureIndex,
    base: FindingBase,
    label: str,
    root: Path,
    rel: str,
    inventory: LockInventory,
) -> Finding | None:
    """Construct a separate lockfile dependency inventory finding when AI packages match."""
    packages = []
    signatures: set[str] = set()
    for package in inventory.packages:
        if package.root:
            continue
        matches = index.match_dependency(package.ecosystem, package.name)
        if not matches:
            continue
        signatures.update(m.signature_id for m in matches)
        packages.append(
            {
                "ecosystem": package.ecosystem,
                "name": package.name,
                "version": package.version,
                "source_type": package.source,
                "relationship": package.relationship,
            }
        )
    if not packages:
        return None
    finding = base(
        label,
        root,
        rel,
        Kind.FRAMEWORK_USAGE,
        f"AI dependency lockfile inventory: {rel}",
        "lockfile-inventory",
    )
    finding.frameworks = sorted(signatures)
    finding.metadata["lockfile_inventory"] = {
        "format": inventory.format,
        "package_count": sum(not p.root for p in inventory.packages),
        "dependency_edge_count": inventory.edge_count,
        "roots_known": inventory.roots_known,
        "matched_packages": packages,
        "limitations": inventory.limitations,
    }
    finding.add_tag("dependency-inventory-only")
    finding.add_evidence(
        Evidence(
            signal="dependency:locked-inventory",
            description="AI dependencies recorded in lockfile; installation and execution unobserved",
            location=rel,
            weight=0.4,
            attributes={"confidence_group": "locked-dependencies"},
        )
    )
    finding.recompute_confidence()
    return finding


def record_posture_and_approvals(
    index: SignatureIndex,
    file: _SourceFile,
    record_fn: Callable[[Match], None],
) -> None:
    """Record settings-variant client matches, posture findings, and approval settings."""
    client = posture_client(file.rel)
    canonical = canonical_settings_path(file.rel)
    if client is not None and canonical is not None and canonical != file.rel:
        sig_id = CLIENT_SIGNATURES[client]
        if not any(m.signature_id == sig_id for m in file.file_matches):
            for m in index.match_file(canonical):
                if m.signature_id == sig_id:
                    record_fn(m)
    for issue in assess_posture(file.rel, file.text) or []:
        sig_id = CLIENT_SIGNATURES[issue.client]
        entry = {**issue.as_dict(), "file": file.rel}
        if entry not in file.proj.posture.setdefault(sig_id, []):
            file.proj.posture[sig_id].append(entry)
    if not posture_parseable(file.rel, file.text):
        _note_unread_settings(file.proj, file.rel)
    for setting in approval_settings(file.rel, file.text) or []:
        sig_id = CLIENT_SIGNATURES[setting.client]
        approval = {**setting.as_dict(), "file": file.rel}
        if approval not in file.proj.approvals.setdefault(sig_id, []):
            file.proj.approvals[sig_id].append(approval)


def assign_source_agent_regions(
    file: _SourceFile,
    content_text: str,
    bound: list[Match],
    max_ast_nodes: int | None,
) -> None:
    """Bind source-granularity Python agent constructions and their tool regions."""
    verified = {
        tuple(m.extra["bound_call_span"])
        for m in bound
        if m.extra.get("verified_agent") and m.extra.get("bound_call_span")
    }
    regions: dict[tuple[int, int], ToolRegions] = {}
    unresolved: list[tuple[int, int]] = []
    names = named_construction_spans(
        content_text,
        max_ast_nodes=max_ast_nodes,
        verified_spans=verified,
        tool_regions=regions,
        unresolved_regions=unresolved,
    )
    file.source_agent_regions = [
        (start, end, names[span])
        for span, region in regions.items()
        for start, end in (*region.bodies, *region.declarations)
    ]
    if any(
        m.extra.get("registered_tool_paths")
        or (m.extra.get("verified_agent") and not m.extra.get("bound_call_span"))
        for m in bound
    ):
        unresolved = [(0, len(content_text))]
    file.project_tool_regions = unresolved
    for m in bound:
        span = m.extra.get("bound_call_span")
        if span is not None and tuple(span) in verified and tuple(span) in names:
            m.extra["source_agent_binding"] = names[tuple(span)]


def collect_model_literal_matches(
    index: SignatureIndex,
    content_text: str,
    comments: Sequence[tuple[int, int]],
    *,
    source: bool,
) -> tuple[list[Match], bool]:
    """Extract and match bounded model-identifier literals from source or configuration text."""
    lowered_text = content_text.lower()
    if not any(stem in lowered_text for stem in _MODEL_STEMS):
        return [], False
    starts = [start for start, _ in comments]
    ends = [end for _, end in comments]

    def in_comment(offset: int) -> bool:
        previous = bisect_right(starts, offset) - 1
        return previous >= 0 and offset < ends[previous]

    literals, limited = _extract_raw_model_literals(
        content_text, in_comment if starts else None, source=source
    )
    first: dict[str, int] = {}
    for offset, value in sorted(literals):
        first.setdefault(value, offset)
    limited = limited or len(first) > MAX_MODEL_LITERALS_PER_FILE
    distinct = sorted((offset, value) for value, offset in first.items())[:MAX_MODEL_LITERALS_PER_FILE]
    distinct.sort()
    return _match_distinct_model_literals(index, content_text, distinct, source=source), limited


def _extract_raw_model_literals(
    content_text: str,
    excluded: Callable[[int], bool] | None,
    *,
    source: bool,
) -> tuple[list[tuple[int, str]], bool]:
    quoted = _finditer(
        _MODEL_QUOTED_RE,
        content_text,
        "model identifiers",
        MAX_MODEL_LITERAL_OCCURRENCES + 1,
        excluded,
        lambda m: _has_model_stem(m.group(2)),
    )
    limited = len(quoted) > MAX_MODEL_LITERAL_OCCURRENCES
    literals = [(m.start(2), m.group(2)) for m in quoted[:MAX_MODEL_LITERAL_OCCURRENCES]]
    if not source:
        keyed = _finditer(
            _MODEL_KEY_VALUE_RE,
            content_text,
            "model identifiers",
            MAX_MODEL_LITERAL_OCCURRENCES + 1,
            selected=lambda m: _has_model_stem(m.group(1)),
        )
        limited = limited or len(keyed) > MAX_MODEL_LITERAL_OCCURRENCES
        literals.extend((m.start(1), m.group(1)) for m in keyed[:MAX_MODEL_LITERAL_OCCURRENCES])
    return literals, limited


def _match_distinct_model_literals(
    index: SignatureIndex,
    content_text: str,
    literals: list[tuple[int, str]],
    *,
    source: bool,
) -> list[Match]:
    line_at = line_counter(content_text)
    kept: dict[str, int] = {}
    seen: set[tuple[str, str]] = set()
    matched: list[Match] = []
    for offset, value in literals:
        candidates = _model_literal_candidates(value)
        if not candidates:
            continue
        line = line_at(offset)
        for candidate in candidates:
            for m in index.match_model(candidate):
                key = (m.signature_id, candidate)
                if key in seen or kept.get(m.signature_id, 0) >= MAX_MODEL_MATCHES_PER_SIGNATURE:
                    continue
                seen.add(key)
                kept[m.signature_id] = kept.get(m.signature_id, 0) + 1
                m.line = line
                m.value = candidate
                m.extra["model_literal"] = True
                if not source:
                    m.extra["data_mention"] = True
                matched.append(m)
    return matched


def _model_literal_candidates(value: str) -> list[str]:
    lowered = value.lower()
    if "/" in value and lowered.startswith(_MODEL_ROUTE_PREFIXES):
        tail = value.rsplit("/", 1)[-1]
        if _model_lookalike(tail.lower()):
            return []
        return [value, tail] if len(tail) >= 3 else [value]
    if _model_lookalike(lowered):
        return []
    return [value]


def filter_code_matches(
    file: _SourceFile,
    code_matches: list[Match],
    file_uses_llm: bool,
    bound: list[Match],
    *,
    unbound: Sequence[tuple[int, int]] = (),
    mcp_server_imported: bool = False,
) -> list[Match]:
    """Filter and annotate lexical code matches against bound semantic evidence."""
    bound_signals = {(m.signature_id, id(m.signal), m.line) for m in bound}
    construction_lines = {m.line for m in bound if "mcp_server_construction" in m.extra}
    configured_spans = {m.extra["configured_call_span"] for m in bound if "configured_call_span" in m.extra}
    genkit_spans = {
        m.extra["configured_call_span"]
        for m in bound
        if m.signature_id == "framework.genkit" and "configured_call_span" in m.extra
    }
    tool_spans = [
        span
        for match in bound
        for key in ("registered_tool_regions", "registered_tool_declarations")
        for span in match.extra.get(key, ())
    ]
    kept: list[Match] = []
    for m in code_matches:
        if m.signature_id in _COLOCATED_SIGNATURES and not file_uses_llm:
            continue
        if _within(m.extra.get("start", -1), file.unparsed):
            _mark_unparsed_lexical_match(file, m)
            kept.append(m)
            continue
        if file.lang not in {"python", "javascript"}:
            _annotate_polyglot_lexical_match(file, m)
            kept.append(m)
            continue
        if m.signature.category != "framework":
            if _keep_non_framework_code_match(
                file,
                m,
                construction_lines=construction_lines,
                configured_spans=configured_spans,
                genkit_spans=genkit_spans,
                tool_spans=tool_spans,
                mcp_server_imported=mcp_server_imported,
            ):
                kept.append(m)
            continue
        if (m.signature_id, id(m.signal), m.line) in bound_signals or (
            _bundled_signature(m.signature) and not _within(m.extra.get("start", -1), unbound)
        ):
            continue
        m.extra["lexical_source"] = file.lang
        kept.append(m)
    return kept


def _mark_unparsed_lexical_match(file: _SourceFile, m: Match) -> None:
    m.extra.update(
        lexical_source=file.lang,
        verified_agent=False,
        source_capabilities=[],
        source_unparsed=True,
    )
    if m.signature_id == "protocol.mcp":
        m.extra["mcp_construction_unbound"] = True


def _annotate_polyglot_lexical_match(file: _SourceFile, m: Match) -> None:
    m.extra["lexical_source"] = file.lang
    if file.ext == ".cs" and m.signature_id == "heuristic.tool-use":
        m.extra["contextual_capabilities"] = m.capabilities()
    if (file.lang == "go" and m.signature_id == "framework.langchaingo") or (
        file.ext == ".cs"
        and m.signature_id == "framework.microsoft-extensions-ai"
        and not m.signal.agent_indicator
    ):
        m.extra["verified_agent"] = False
        m.extra["source_capabilities"] = []


def _keep_non_framework_code_match(
    file: _SourceFile,
    m: Match,
    *,
    construction_lines: set[int | None],
    configured_spans: set[tuple[int, int]],
    genkit_spans: set[tuple[int, int]],
    tool_spans: list[tuple[int, int]],
    mcp_server_imported: bool,
) -> bool:
    if m.signature_id == "protocol.mcp" and "mcp-server" in m.signal.capabilities:
        if m.line in construction_lines:
            return False
        if (
            not m.signal.ambiguous
            and not mcp_server_imported
            and not _MCP_REGISTRATION_RE.search(m.value)
            and not any(pattern.search(m.value) for _, pattern in _MCP_TRANSPORTS)
        ):
            m.extra["mcp_construction_unbound"] = True
    offset = m.extra.get("start", -1)
    if m.signature_id in _TOOL_HEURISTIC_SIGNATURES and not _within(offset, tool_spans):
        m.extra["contextual_capabilities"] = m.capabilities()
    if _suppressed_option_heuristic(m, offset, configured_spans, genkit_spans):
        return False
    if m.signature_id == "heuristic.tool-use" and re.match(r"tools\s*[=:]", m.value):
        m.extra["source_capabilities"] = []
    if m.signature_id in _LEXICAL_PROTOCOL_SIGNATURES:
        m.extra["source_capabilities"] = []
    m.extra["verified_agent"] = False
    if m.signature_id in _TOOL_HEURISTIC_SIGNATURES:
        _attach_source_agent_bindings(file, m, offset)
    return True


def _suppressed_option_heuristic(
    m: Match,
    offset: int,
    configured_spans: set[tuple[int, int]],
    genkit_spans: set[tuple[int, int]],
) -> bool:
    if m.signature_id == "heuristic.tool-use" and any(start <= offset < end for start, end in genkit_spans):
        return True
    if (
        m.signature_id in {"heuristic.tool-use", "heuristic.memory"}
        and re.match(r"(?:tools|checkpointer)\s*[=:]", m.value)
        and any(start <= offset < end for start, end in configured_spans)
    ):
        return True
    return bool(
        m.signature_id == "heuristic.tool-use" and re.fullmatch(r"tools\s*=\s*(?:None|False)\s*", m.value)
    )


def _attach_source_agent_bindings(file: _SourceFile, m: Match, offset: int) -> None:
    bindings = {binding for start, end, binding in file.source_agent_regions if start <= offset < end}
    if bindings:
        m.extra["source_agent_bindings"] = sorted(bindings)
        if _within(offset, file.project_tool_regions):
            m.extra["source_agent_shared"] = True


def collect_mcp_server_constructions(
    file: _SourceFile,
    code_matches: list[Match],
    bound: list[Match],
) -> None:
    """Remember where a source file constructs an MCP server, bounded per project."""
    proj = file.proj
    constructions: dict[tuple[int, str], Match] = {}
    for m in (*bound, *code_matches):
        if (
            m.signature_id != "protocol.mcp"
            or m.signal.type != "code"
            or "mcp-server" not in m.signal.capabilities
            or m.signal.ambiguous
            or m.extra.get("mcp_construction_unbound")
            or (m.signature_id, id(m.signal), m.value, file.rel, m.line) not in proj.seen
        ):
            continue
        if "mcp_server_construction" not in m.extra and (
            _MCP_REGISTRATION_RE.search(m.value)
            or any(pattern.search(m.value) for _, pattern in _MCP_TRANSPORTS)
        ):
            continue
        constructions.setdefault((m.line or 0, m.value), m)
    for (line, _), m in sorted(constructions.items()):
        if len(proj.mcp_server_constructions) >= _MAX_MCP_SERVER_CONSTRUCTIONS:
            proj.mcp_server_constructions_limited = True
            return
        proj.mcp_server_constructions.append(
            {
                "file": file.rel,
                "line": line,
                "construct": m.value,
                "language": file.lang,
                "bound": "mcp_server_construction" in m.extra,
            }
        )


def image_matches_for_artifact(index: SignatureIndex, art: Artifact) -> list[Match]:
    """An image identifies Kubernetes only inside a parsed workload PodSpec."""
    return [
        match
        for match in index.match_image(art.value)
        if match.signature_id != "cloud.kubernetes-agent-workloads"
        or art.extra.get("kubernetes_workload") is True
    ]


def populate_agent_definition_info(fm: Any, info: dict[str, Any]) -> None:
    """Copy bounded, sanitized frontmatter fields onto an agent definition summary."""
    if not isinstance(fm, dict):
        return
    clean_fm = sanitize(fm)
    for key in (
        "name",
        "description",
        "tools",
        "model",
        "permissionMode",
        "mode",
        "globs",
        "alwaysApply",
    ):
        if key in clean_fm:
            val = clean_fm[key]
            info[key] = truncate(sanitize_text(val), 200) if isinstance(val, str) else _clip(sanitize(val))


def looks_like_mcp_config(
    rel: str,
    name: str,
    text: str,
    document: Any = None,
    *,
    yaml_check: Callable[[str], bool | None] | None = None,
) -> bool:
    """Whether a file is an MCP client or registry configuration; ``document`` is its parse if held."""
    lower = name.lower()
    if "{{" in rel or lower.endswith((".lock.yml", ".lock.yaml")):
        return False
    if lower == "server.json":
        return _looks_like_mcp_server_json(text, document)
    if lower in _DEDICATED_MCP_CONFIG_NAMES:
        return True
    if lower in MCP_CONFIG_NAMES or rel.endswith(_MCP_STRUCTURE_SUFFIXES):
        return _content_declares_mcp(rel, text, document, yaml_check=yaml_check)
    return False


def _looks_like_mcp_server_json(text: str, document: Any) -> bool:
    if document is not None:
        data = document
    else:
        try:
            data = _load_json_lenient(text)
        except (ValueError, RecursionError):
            return False
    if not isinstance(data, dict):
        return False
    explicit = data.get("mcpServers", data.get("mcp_servers"))
    if isinstance(explicit, dict) and bool(explicit):
        return True
    if not isinstance(data.get("name"), str) or not data["name"].strip():
        return False
    packages = data.get("packages")
    remotes = data.get("remotes")
    valid_pkg = isinstance(packages, list) and any(
        isinstance(p, dict)
        and isinstance(p.get("registryType"), str)
        and isinstance(p.get("identifier"), str)
        and p["identifier"].strip()
        for p in packages
    )
    valid_remote = isinstance(remotes, list) and any(
        isinstance(r, dict)
        and isinstance(r.get("url"), str)
        and r["url"].startswith(("https://", "http://"))
        and r.get("type") in {"streamable-http", "sse"}
        for r in remotes
    )
    return bool(valid_pkg or valid_remote)


def _yaml_declares_mcp(text: str) -> bool | None:
    """Whether a YAML file's structure configures MCP servers; None when it cannot be read."""
    try:
        data = strict_bounded_safe_load(text, require_string_keys=False)
    except (ValueError, RecursionError, yaml.YAMLError):
        return None
    return _document_declares_mcp(data)


def _mentions_mcp_keys(text: str) -> bool:
    """Whether ``text`` names an MCP server table key anywhere: the cheap check that comes first."""
    return (
        '"mcpServers"' in text
        or '"mcp_servers"' in text
        or "mcpServers:" in text
        or "mcp_servers:" in text
        or "[mcp_servers." in text
        or re.search(r"(?m)^[ \t]*\[mcp_servers\][ \t]*(?:#.*)?$", text) is not None
        or re.search(r"(?m)^[ \t]*mcp_servers\.[A-Za-z0-9_-]+[ \t]*=", text) is not None
        or ('"mcp"' in text and '"servers"' in text)
        or ("mcp:" in text and "servers:" in text)
    )


def _content_declares_mcp(
    rel: str,
    text: str,
    document: Any,
    *,
    yaml_check: Callable[[str], bool | None] | None = None,
) -> bool:
    """Whether a file the MCP parser decides by its content declares servers; ``document`` is its parse."""
    if _WORKFLOW_FILE.search(rel) is not None:
        return _mentions_mcp_keys(text)
    if document is not None:
        declared = _document_declares_mcp(document)
        return declared if declared is not None else _names_mcp_key(rel, text)
    if not _text_may_declare_mcp(text):
        return False
    if rel.endswith(".json") and json_readings_declare_mcp(text) is False:
        return False
    if rel.endswith(_YAML_SUFFIXES):
        checker = yaml_check or _yaml_declares_mcp
        declared = checker(text)
        return _names_mcp_key(rel, text) if declared is None else declared
    return True


def _text_may_declare_mcp(text: str) -> bool:
    """``_may_declare_mcp`` of decoded text: its bytes lower-cased, without NUL characters."""
    return _may_declare_mcp(text.replace("\x00", "").encode("utf-8", "replace").lower())


def _blank(text: str) -> bool:
    """Whether ``text`` holds nothing but JSON, YAML and TOML whitespace (and a byte-order mark)."""
    return not text.strip(" \t\r\n\ufeff")
