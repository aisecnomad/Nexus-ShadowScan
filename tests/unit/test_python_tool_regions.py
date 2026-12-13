"""Exact source spans for tool registration, local calls and escaped functions."""

from __future__ import annotations

import ast

import pytest

from shadowscan.connectors.code.tool_attribution import ToolRegions, python_tool_regions


def _names(source: str, spans: tuple[tuple[int, int], ...] | list[tuple[int, int]]) -> list[str]:
    return [source[start:end] for start, end in spans]


def _constructor(statement: ast.stmt) -> ast.Call:
    assert isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call)
    return statement.value


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_immediate_class_expressions_and_deferred_methods_have_distinct_regions(newline: str) -> None:
    source = """\
def lookup():
    class Adapter(make_base(), metaclass=make_meta()):
        label = '雪', register()
        def fetch(self):
            return deferred()
    return Adapter()
agent = Agent(tools=[lookup])
""".replace("\n", newline)
    tree = ast.parse(source)
    constructor = _constructor(tree.body[-1])
    escapes: list[tuple[int, int]] = []
    regions = python_tool_regions(source, tree, [(constructor, None)], [], set(), escapes=escapes)
    assert _names(source, regions.bodies) == ["make_base", "make_meta", "register", "Adapter"]
    assert _names(source, escapes) == ["deferred"]


def test_recursive_helpers_keep_constructor_and_registration_evidence_separate() -> None:
    source = """\
from decorators import registered
def first():
    return second()
def second():
    if False:
        skipped()
    else:
        first()
    return done()
@registered
def separate():
    return extra()
active = Agent(tools=[first])
idle = Agent(tools=[])
"""
    tree = ast.parse(source)
    active, idle = map(_constructor, tree.body[-2:])
    separate = tree.body[-3]
    assert isinstance(separate, ast.FunctionDef)
    decorator = separate.decorator_list[0]
    each: dict[int, ToolRegions] = {}
    escapes: list[tuple[int, int]] = []
    result = python_tool_regions(
        source,
        tree,
        [(active, None), (idle, None)],
        [(None, decorator.lineno, True)],
        set(),
        each=each,
        escapes=escapes,
    )
    assert _names(source, result.bodies) == ["second", "first", "done", "extra"]
    assert _names(source, result.declarations) == ["@registered"]
    assert _names(source, each[id(active)].bodies) == ["second", "first", "done"]
    assert not each[id(active)].declarations
    assert each[id(idle)] == ToolRegions()
    assert not escapes
