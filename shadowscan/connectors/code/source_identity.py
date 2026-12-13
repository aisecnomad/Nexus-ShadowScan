"""Bounded identities for unique named Python source constructions.

This pass consumes import-proved call spans. It does not discover agents or
claim that a source construction represents one deployed runtime instance.
"""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass

from shadowscan.connectors.code.tool_attribution import ToolRegions, python_tool_regions
from shadowscan.utils.text import python_source_lines

DEFAULT_MAX_AST_NODES = 200_000
MAX_BINDING_LENGTH = 256

_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_CONTROL = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Match)


@dataclass
class _WalkResult:
    writes: Counter[tuple[tuple[str, ...], str]]
    definitions: Counter[tuple[str, ...]]
    external: set[tuple[tuple[str, ...], str]]
    wildcards: set[tuple[str, ...]]
    candidates: list[tuple[tuple[str, ...], str, ast.Call]]
    calls: list[ast.Call]


def _record_node_writes(node: ast.AST, scope: tuple[str, ...], result: _WalkResult) -> None:
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        result.external.update((scope, name) for name in node.names)
    elif isinstance(node, (ast.Import, ast.ImportFrom)):
        for alias in node.names:
            if alias.name == "*":
                result.wildcards.add(scope)
            else:
                name = alias.asname or (
                    alias.name.split(".", 1)[0] if isinstance(node, ast.Import) else alias.name
                )
                result.writes[(scope, name)] += 1
    elif (
        isinstance(node, ast.ExceptHandler)
        and node.name
        or isinstance(node, (ast.MatchAs, ast.MatchStar))
        and node.name
    ):
        result.writes[(scope, node.name)] += 1
    elif isinstance(node, ast.MatchMapping) and node.rest:
        result.writes[(scope, node.rest)] += 1
    elif isinstance(node, ast.arg):
        result.writes[(scope, node.arg)] += 1
    elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        result.writes[(scope, node.id)] += 1


def _direct_assignment_call(node: ast.AST) -> tuple[ast.Name, ast.Call] | None:
    call: ast.AST | None = None
    target: ast.AST | None = None
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        call, target = node.value, node.targets[0]
    elif isinstance(node, ast.AnnAssign):
        call, target = node.value, node.target
    if isinstance(call, ast.Call) and isinstance(target, ast.Name):
        return target, call
    return None


def _walk_bindings(tree: ast.AST, budget: int, *, collect_calls: bool) -> _WalkResult | None:
    result = _WalkResult(Counter(), Counter(), set(), set(), [], [])
    pending: list[tuple[ast.AST, tuple[str, ...], bool]] = [(tree, (), False)]
    count = 0
    while pending:
        node, scope, blocked = pending.pop()
        count += 1
        if count > budget:
            return None
        if isinstance(node, _SCOPES):
            result.writes[(scope, node.name)] += 1
            scope = (*scope, node.name)
            result.definitions[scope] += 1
        else:
            _record_node_writes(node, scope, result)
        if not blocked and (assigned := _direct_assignment_call(node)) is not None:
            result.candidates.append((scope, assigned[0].id, assigned[1]))
        if collect_calls and isinstance(node, ast.Call):
            result.calls.append(node)
        # TryStar is available from Python 3.11, the minimum supported version.
        blocked = blocked or isinstance(node, (*_CONTROL, ast.TryStar))
        pending.extend((child, scope, blocked) for child in ast.iter_child_nodes(node))
    return result


def _eligible_constructions(walk: _WalkResult) -> list[tuple[tuple[str, ...], str, ast.Call]]:
    eligible: list[tuple[tuple[str, ...], str, ast.Call]] = []
    for scope, name, call in walk.candidates:
        key = (scope, name)
        binding = ".".join((*scope, name))
        if (
            walk.writes[key] != 1
            or key in walk.external
            or scope in walk.wildcards
            or len(binding) > MAX_BINDING_LENGTH
            or any(walk.definitions[scope[:number]] != 1 for number in range(1, len(scope) + 1))
            or call.end_lineno is None
            or call.end_col_offset is None
        ):
            continue
        eligible.append((scope, binding, call))
    return eligible


def _compute_positions(text: str, calls: list[ast.Call]) -> dict[tuple[int, int], int]:
    lines = python_source_lines(text)
    offsets: list[int] = []
    total = 0
    for line in lines:
        offsets.append(total)
        total += len(line)
    coordinates: dict[int, set[int]] = {}
    for call in calls:
        assert call.end_lineno is not None and call.end_col_offset is not None
        coordinates.setdefault(call.lineno, set()).add(call.col_offset)
        coordinates.setdefault(call.end_lineno, set()).add(call.end_col_offset)
    positions: dict[tuple[int, int], int] = {}
    for line_number, columns in coordinates.items():
        # Encode each line once and decode disjoint slices: many calls on a
        # long non-ASCII line must not repeatedly decode the entire prefix.
        encoded = lines[line_number - 1].encode("utf-8")
        previous = 0
        chars = offsets[line_number - 1]
        for column in sorted(columns):
            chars += len(encoded[previous:column].decode("utf-8"))
            positions[(line_number, column)] = chars
            previous = column
    return positions


def _span_of(call: ast.Call, positions: dict[tuple[int, int], int]) -> tuple[int, int]:
    assert call.end_lineno is not None and call.end_col_offset is not None
    return positions[(call.lineno, call.col_offset)], positions[(call.end_lineno, call.end_col_offset)]


def _is_empty_collection(node: ast.AST | None) -> bool:
    return (
        isinstance(node, (ast.List, ast.Tuple, ast.Set))
        and not node.elts
        or isinstance(node, ast.Dict)
        and not node.keys
    )


def _literal_tools_key(
    call: ast.Call,
    tools: ast.AST,
    scopes: dict[int, tuple[str, ...]],
) -> tuple[tuple[str, ...], str, tuple[str, ...]] | None:
    if not isinstance(tools, (ast.List, ast.Tuple)):
        return None
    if not all(isinstance(entry, ast.Name) for entry in tools.elts):
        return None
    return (
        scopes[id(call)],
        type(tools).__name__,
        tuple(entry.id for entry in tools.elts if isinstance(entry, ast.Name)),
    )


def _resolve_verified_tool_regions(
    text: str,
    tree: ast.AST,
    calls: list[ast.Call],
    positions: dict[tuple[int, int], int],
    found: dict[tuple[int, int], str],
    scopes: dict[int, tuple[str, ...]],
    verified_spans: set[tuple[int, int]],
    tool_regions: dict[tuple[int, int], ToolRegions],
    unresolved_regions: list[tuple[int, int]] | None,
) -> None:
    requested: list[ast.Call] = []
    duplicates: list[ast.Call] = []
    owners: dict[tuple[int, int], ast.Call] = {}
    shared_regions: dict[tuple[tuple[str, ...], str, tuple[str, ...]], ast.Call] = {}
    opaque = False
    for call in calls:
        span = _span_of(call, positions)
        if span not in verified_spans:
            continue
        # Only the keyword tools argument qualifies here. Positional
        # factories need their resolved SDK symbol, unavailable in this
        # identity pass, and remain project-level context.
        tools = next((keyword.value for keyword in call.keywords if keyword.arg == "tools"), None)
        keywords = [keyword.arg for keyword in call.keywords]
        literal_keywords = None not in keywords and len(set(keywords)) == len(keywords)
        # Unpacked or duplicate options can register tools this keyword pass
        # cannot see, so they may share any registered body. A local function
        # in a positional option is a reference the tool pass's escapes find.
        opaque = opaque or not literal_keywords
        # Missing/empty tool registrations have no local bodies and need no
        # tool pass, preserving each one's independent inventory identity.
        if tools is None or _is_empty_collection(tools):
            if span in found:
                tool_regions[span] = ToolRegions()
            continue
        region_key = _literal_tools_key(call, tools, scopes) if span in found and literal_keywords else None
        if region_key is not None:
            # Literal names resolve against the same unique lexical scope.
            # The tool pass rejects rebinding and wildcard imports globally,
            # so identical registrations in that scope share its result.
            # Unpacked/duplicate keywords keep the resolver's opaque path.
            if region_key in shared_regions:
                owners[span] = shared_regions[region_key]
                duplicates.append(call)
                continue
            shared_regions[region_key] = call
        requested.append(call)
        owners[span] = call
    resolved: dict[int, ToolRegions] = {}
    escapes: list[tuple[int, int]] = []
    if requested:
        # One pass for the whole file: a registry of many agents must not
        # repeat the whole-file tool analysis for every construction.
        python_tool_regions(
            text,
            tree,
            [(call, None) for call in requested],
            [],
            set(),
            each=resolved,
            escapes=escapes,
            duplicates=duplicates,
        )
    for span, call in owners.items():
        if span in found:
            tool_regions[span] = resolved[id(call)]
        elif unresolved_regions is not None:
            unresolved_regions.extend((*resolved[id(call)].bodies, *resolved[id(call)].declarations))
    if unresolved_regions is not None:
        unresolved_regions.extend(escapes)
        if opaque or not verified_spans <= {_span_of(call, positions) for call in calls}:
            unresolved_regions.append((0, len(text)))


def named_construction_spans(
    text: str,
    *,
    max_ast_nodes: int | None = None,
    verified_spans: set[tuple[int, int]] | None = None,
    tool_regions: dict[tuple[int, int], ToolRegions] | None = None,
    unresolved_regions: list[tuple[int, int]] | None = None,
) -> dict[tuple[int, int], str]:
    """Return stable scoped names of direct, unique, straight-line assignments.

    Reassignment, repeated scope definitions, control-flow assignments,
    global/nonlocal writes, attributes and unbound expressions are excluded.
    The same AST-node budget as source binding applies; an unsupported or
    over-budget input yields no identities rather than guessing from lines.

    With ``verified_spans``, ``tool_regions`` receives each verified named
    construction's keyword tool regions, all resolved in one tool pass.
    ``unresolved_regions`` receives what verified constructions without an
    identity can reach, and what a local function reaches when other code
    can obtain it (passed elsewhere, stored, wrapped or computed into tools:
    see ``python_tool_regions``); the whole text when one construction's
    options are unpacked or repeated.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    walk = _walk_bindings(
        tree,
        max_ast_nodes or DEFAULT_MAX_AST_NODES,
        collect_calls=verified_spans is not None,
    )
    if walk is None:
        return {}
    eligible = _eligible_constructions(walk)
    calls = [call for call in walk.calls if call.end_lineno is not None and call.end_col_offset is not None]
    positions = _compute_positions(text, [*(call for _, _, call in eligible), *calls])
    found = {_span_of(call, positions): binding for _, binding, call in eligible}
    if tool_regions is None or verified_spans is None:
        return found
    scopes = {id(call): scope for scope, _, call in eligible}
    _resolve_verified_tool_regions(
        text,
        tree,
        calls,
        positions,
        found,
        scopes,
        verified_spans,
        tool_regions,
        unresolved_regions,
    )
    return found
