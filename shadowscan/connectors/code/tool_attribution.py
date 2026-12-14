"""Narrow connections between Python agent registrations and local tool bodies.

This is a static registration check, not an execution attestation or general
call-graph analysis. Only unambiguous same-scope function names and literal
tool collections qualify. Imported, aliased or dynamically assembled tools
remain opaque; their configured tool-use evidence is retained by the binder.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from shadowscan.connectors.code.provider_tools import python_provider_tool_literals
from shadowscan.signatures.matcher import pattern_timeout
from shadowscan.utils.text import python_source_lines

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNCTIONS, ast.ClassDef, ast.Lambda)
# Builtins that reach a module's functions by name ('globals()[name](...)').
_DYNAMIC_LOOKUPS = frozenset({"eval", "exec", "globals"})
_Walk = tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...], tuple[ast.AST, ...]]


@dataclass(frozen=True)
class ToolRegions:
    """Source regions attributable to a registered local tool, including its helpers."""

    bodies: tuple[tuple[int, int], ...] = ()
    declarations: tuple[tuple[int, int], ...] = ()


class _ControlFlow:
    """Cache possible exits of each statement and share the source matching deadline."""

    def __init__(self) -> None:
        self.outcomes: dict[int, frozenset[str]] = {}
        self.steps = 0

    def checkpoint(self) -> None:
        self.steps += 1
        if self.steps % 256 == 0:
            pattern_timeout()

    def block_outcomes(self, statements: list[ast.stmt]) -> set[str]:
        result = {"next"}
        for statement in statements:
            self.checkpoint()
            if "next" not in result:
                break
            result.remove("next")
            result.update(self.statement_outcomes(statement))
        return result

    def statement_outcomes(self, statement: ast.stmt) -> frozenset[str]:
        if id(statement) in self.outcomes:
            return self.outcomes[id(statement)]
        result: set[str] = {"next"}
        if isinstance(statement, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            result = {type(statement).__name__.lower()}
        elif isinstance(statement, ast.If):
            if isinstance(statement.test, ast.Constant):
                result = self.block_outcomes(statement.body if statement.test.value else statement.orelse)
            else:
                result = self.block_outcomes(statement.body) | self.block_outcomes(statement.orelse)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            result = self.block_outcomes(statement.body)
            if "raise" in result:
                result.add("next")  # A context manager can suppress an exception.
        elif isinstance(statement, ast.Try):
            result = self.block_outcomes(statement.body)
            if "next" in result:
                result.remove("next")
                result.update(self.block_outcomes(statement.orelse))
            # Implicit exceptions can enter any handler, even when the body
            # has a return. Do not assume exception types or handler selection.
            for handler in statement.handlers:
                result.update(self.block_outcomes(handler.body))
            final = self.block_outcomes(statement.finalbody)
            result = (result if "next" in final else set()) | (final - {"next"})
        self.outcomes[id(statement)] = frozenset(result)
        return self.outcomes[id(statement)]

    def unreachable_children(self, node: ast.AST) -> set[int]:
        unreachable: set[int] = set()
        for _, value in ast.iter_fields(node):
            if (
                not isinstance(value, list)
                or not value
                or not all(isinstance(part, ast.stmt) for part in value)
            ):
                continue
            continuing = True
            for statement in value:
                self.checkpoint()
                if not continuing:
                    unreachable.add(id(statement))
                else:
                    continuing = "next" in self.statement_outcomes(statement)
        # Constant tests can rule out an entire branch. Index it once instead
        # of looking up every child in the list of dead statements.
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
            unreachable.update(map(id, node.orelse if node.test.value else node.body))
        elif isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and not node.test.value:
            unreachable.update(map(id, node.body))
        return unreachable


class _Bindings:
    """Lexical bindings and reachable definitions indexed once for one source tree."""

    def __init__(self, tree: ast.AST) -> None:
        self.root = id(tree)
        self.flow = _ControlFlow()
        self.scopes: dict[int, int] = {}
        self.stores: Counter[tuple[int, str]] = Counter()
        self.definitions: dict[tuple[int, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.objects: dict[tuple[int, str], ast.Call] = {}
        self.wildcards: set[int] = set()
        self.imported: set[tuple[int, str]] = set()
        self.redirects: dict[int, set[str]] = {}
        self.global_names: dict[int, set[str]] = {}
        self.parents: dict[int, int | None] = {self.root: None}
        self.owners: dict[int, ast.AST] = {self.root: tree}
        self.evaluation_scopes: dict[int, int] = {}
        self.live: set[int] = set()
        self.nodes: list[ast.AST] = []
        self._index(tree)
        # A global/nonlocal write can replace an outer helper through a separate
        # function call. Without executing that call, every same-spelled binding
        # must remain opaque. Read-only declarations do not invalidate a helper.
        self.uncertain = {
            name for scope, names in self.redirects.items() for name in names if self.stores[scope, name]
        }

    def _index(self, tree: ast.AST) -> None:
        pending = [(tree, self.root, True)]
        while pending:
            node, scope, active = pending.pop()
            scope = self.evaluation_scopes.get(id(node), scope)
            if len(self.nodes) % 256 == 0:
                pattern_timeout()
            self.nodes.append(node)
            self.scopes[id(node)] = scope
            if active:
                self.live.add(id(node))
            self._record_binding(node, scope, active)
            if active and isinstance(node, (ast.Assign, ast.AnnAssign)):
                self._record_object(node, scope)
            child_scope = self._child_scope(node, scope)
            unreachable = self.flow.unreachable_children(node)
            for child in ast.iter_child_nodes(node):
                pending.append((child, child_scope, active and id(child) not in unreachable))

    def _record_binding(self, node: ast.AST, scope: int, active: bool) -> None:
        # Even unreachable stores shadow outer names. Only live definitions
        # can supply a tool body.
        if isinstance(node, _FUNCTIONS):
            self.stores[scope, node.name] += 1
            if active:
                self.definitions[scope, node.name] = node
        elif isinstance(node, ast.ClassDef):
            self.stores[scope, node.name] += 1
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            self.stores[scope, node.id] += 1
        elif isinstance(node, ast.arg):
            self.stores[scope, node.arg] += 1
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    self.wildcards.add(scope)
                key = scope, alias.asname or alias.name.split(".", 1)[0]
                self.stores[key] += 1
                self.imported.add(key)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            self.stores[scope, node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self.stores[scope, node.rest] += 1
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.redirects.setdefault(scope, set()).update(node.names)
            if isinstance(node, ast.Global):
                self.global_names.setdefault(scope, set()).update(node.names)

    def _record_object(self, node: ast.Assign | ast.AnnAssign, scope: int) -> None:
        if not isinstance(node.value, ast.Call):
            return
        if isinstance(node, ast.Assign):
            if len(node.targets) != 1:
                return
            target = node.targets[0]
        else:
            target = node.target
        if isinstance(target, ast.Name):
            self.objects[scope, target.id] = node.value

    def _child_scope(self, node: ast.AST, scope: int) -> int:
        if not isinstance(node, _SCOPES):
            return scope
        # Methods close over the enclosing function or module, skipping classes.
        parent = scope
        while isinstance(self.owners[parent], ast.ClassDef):
            parent = self.parents[parent] or self.root
        self.parents[id(node)] = parent
        self.owners[id(node)] = node
        if isinstance(node, (*_FUNCTIONS, ast.Lambda)):
            # Parameter bindings belong to the new scope; their defaults and
            # annotations are evaluated when the function object is created.
            expressions: list[ast.AST] = [*node.args.defaults, *filter(None, node.args.kw_defaults)]
            arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            arguments.extend(arg for arg in (node.args.vararg, node.args.kwarg) if arg is not None)
            expressions.extend(arg.annotation for arg in arguments if arg.annotation is not None)
            if isinstance(node, _FUNCTIONS):
                expressions.extend(node.decorator_list)
                if node.returns is not None:
                    expressions.append(node.returns)
            self.evaluation_scopes.update((id(expression), scope) for expression in expressions)
        return id(node)

    def binding_scope(self, name: str, scope: int) -> int | None:
        if name in self.uncertain:
            return None
        current: int | None = scope
        while current is not None:
            if current in self.wildcards:
                return None
            if name in self.global_names.get(current, ()) and current != self.root:
                current = self.root
                continue
            if self.stores[current, name]:
                return current if self.stores[current, name] == 1 else None
            current = self.parents.get(current)
        return None

    def local_callable(self, value: ast.AST, scope: int) -> ast.AST | None:
        """The lambda, or the uniquely bound local function, that ``value`` denotes."""
        if isinstance(value, ast.Lambda):
            return value
        if isinstance(value, ast.Name) and (resolved := self.binding_scope(value.id, scope)) is not None:
            return self.definitions.get((resolved, value.id))
        return None

    def foreign(self, expression: ast.AST, scope: int, stored: set[str]) -> bool:
        """Whether an expression's root name is imported or a builtin, not local code."""
        while isinstance(expression, (ast.Call, ast.Attribute, ast.Subscript)):
            expression = expression.func if isinstance(expression, ast.Call) else expression.value
        if not isinstance(expression, ast.Name):
            return False
        if (resolved := self.binding_scope(expression.id, scope)) is not None:
            return (resolved, expression.id) in self.imported
        return not self.wildcards and expression.id not in stored


class _SourceSpans:
    """Translate the AST's byte columns into character offsets in the original source."""

    def __init__(self, text: str) -> None:
        self.lines = python_source_lines(text)
        self.offsets = [0]
        for line in self.lines:
            self.offsets.append(self.offsets[-1] + len(line))

    def offset(self, line: int, column: int) -> int:
        # Python AST columns count UTF-8 bytes; matcher offsets count characters.
        return self.offsets[line - 1] + len(self.lines[line - 1].encode()[:column].decode())

    def span(self, node: ast.expr) -> tuple[int, int]:
        # The binder passes expressions from ast.parse with complete positions.
        assert node.end_lineno is not None and node.end_col_offset is not None
        return (
            self.offset(node.lineno, node.col_offset),
            self.offset(node.end_lineno, node.end_col_offset),
        )

    def callee_span(self, node: ast.AST) -> tuple[int, int] | None:
        """Keep invoked names without enclosing deferred callback bodies."""
        if isinstance(node, ast.Name):
            return self.span(node)
        if isinstance(node, ast.Attribute):
            root: ast.AST = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                return self.span(node)
            end = self.span(node)[1]
            return end - len(node.attr), end
        if isinstance(node, ast.Subscript):
            return self.callee_span(node.value)
        return None

    def record_callee(self, node: ast.AST, regions: list[tuple[int, int]]) -> None:
        if (region := self.callee_span(node)) is not None:
            regions.append(region)


class _ToolGraph:
    """Share direct call edges and source spans across every registration in a file."""

    def __init__(self, text: str, tree: ast.AST, constructors: list[tuple[ast.Call, int | None]]) -> None:
        self.bindings = _Bindings(tree)
        self.source = _SourceSpans(text)
        self.length = len(text)
        self.walks: dict[int, _Walk] = {}
        # Any reference outside a resolved tools entry or direct call can
        # make a local function available to other code.
        self.entries: set[int] = set()
        self.literals = python_provider_tool_literals(
            tree,
            {id(call) for call, _ in constructors},
            {id(call): position for call, position in constructors if position is not None},
        )

    def walk(self, function: ast.AST) -> _Walk:
        """A function's invoked callees, its decorators and the local functions it calls.

        Each body is read once per file: constructors sharing a tools
        collection, or tools sharing helpers, reuse what was read.
        """
        if (known := self.walks.get(id(function))) is not None:
            return known
        bodies: list[tuple[int, int]] = []
        declarations: list[tuple[int, int]] = []
        callees: list[ast.AST] = []
        if isinstance(function, _FUNCTIONS):
            for decorator in function.decorator_list:
                start, end = self.source.span(decorator)
                declarations.append((max(0, start - 1), end))
            body: list[ast.AST] = list(function.body)
        else:
            assert isinstance(function, ast.Lambda)
            body = [function.body]
        while body:
            node = body.pop()
            pattern_timeout()
            if id(node) not in self.bindings.live:
                continue
            if isinstance(node, (*_FUNCTIONS, ast.Lambda)):
                self._deferred(node, body, callees)
                continue
            if isinstance(node, ast.ClassDef):
                # A class body runs immediately; its methods are deferred and
                # are handled by the function-object rule above.
                body.extend(node.body)
                body.extend(node.bases)
                body.extend(keyword.value for keyword in node.keywords)
                body.extend(node.decorator_list)
                continue
            if isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
                body.extend(node.body if node.test.value else node.orelse)
                continue
            if isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and not node.test.value:
                body.extend(node.orelse)
                continue
            if isinstance(node, ast.Call):
                # Keep only the invoked expression. A deferred lambda inside
                # its arguments is not established as an executed callback.
                self.source.record_callee(node.func, bodies)
                if isinstance(node.func, (ast.Name, ast.Lambda)) and (
                    chosen := self.bindings.local_callable(node.func, self.bindings.scopes[id(node)])
                ):
                    callees.append(chosen)
            body.extend(ast.iter_child_nodes(node))
        self.walks[id(function)] = (tuple(bodies), tuple(declarations), tuple(callees))
        return self.walks[id(function)]

    def _deferred(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
        body: list[ast.AST],
        callees: list[ast.AST],
    ) -> None:
        # Creating a deferred function still evaluates its defaults and
        # decorators. Its uncalled body remains contextual.
        body.extend(node.args.defaults)
        body.extend(default for default in node.args.kw_defaults if default is not None)
        if isinstance(node, _FUNCTIONS):
            body.extend(node.decorator_list)
            for decorator in node.decorator_list:
                if isinstance(decorator, (ast.Name, ast.Lambda)):
                    chosen = self.bindings.local_callable(decorator, self.bindings.scopes[id(decorator)])
                    if chosen is not None:
                        callees.append(chosen)

    def reach(
        self, functions: Iterable[ast.AST], bodies: set[tuple[int, int]], declarations: set[tuple[int, int]]
    ) -> None:
        """Add what ``functions`` and the local functions they call reach."""
        queue = list(functions)
        visited: set[int] = set()
        while queue:
            function = queue.pop()
            if id(function) in visited:
                continue
            visited.add(id(function))
            own_bodies, own_declarations, callees = self.walk(function)
            bodies.update(own_bodies)
            declarations.update(own_declarations)
            queue.extend(callees)

    def _constructor_entries(self, call: ast.Call, position: int | None) -> Iterable[ast.AST]:
        """Consider only literal collections supplied by unambiguous arguments."""
        keywords = [keyword.arg for keyword in call.keywords]
        if None in keywords or len(set(keywords)) != len(keywords):
            return ()
        value: ast.AST | None = next(
            (keyword.value for keyword in call.keywords if keyword.arg == "tools"), None
        )
        if value is None and position is not None and len(call.args) > position:
            if not any(isinstance(argument, ast.Starred) for argument in call.args[: position + 1]):
                value = call.args[position]
        if isinstance(value, ast.Name):
            value = self.literals.get(id(call), {}).get(value.id)
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            return value.elts
        if isinstance(value, ast.Dict) and all(key is not None for key in value.keys):
            return value.values
        return ()

    def _decorated(self, lines: set[int]) -> dict[int, ast.AST]:
        """Match explicit registrations to reachable decorated definitions."""
        if not lines:
            return {}
        return {
            id(node): node
            for node in self.bindings.nodes
            if isinstance(node, _FUNCTIONS)
            and id(node) in self.bindings.live
            and any(decorator.lineno in lines for decorator in node.decorator_list)
        }

    def resolve(
        self,
        requested: list[tuple[ast.Call, int | None]],
        registered: list[tuple[ast.Call | None, int, bool]],
        dispatched: set[int],
    ) -> ToolRegions:
        selected: dict[int, ast.AST] = {}
        configured_objects: list[tuple[int, int]] = []

        def select(value: ast.AST, scope: int) -> None:
            if isinstance(value, ast.Call):
                self.source.record_callee(value.func, configured_objects)
            elif (function := self.bindings.local_callable(value, scope)) is not None:
                selected[id(function)] = function
            elif (
                isinstance(value, ast.Name)
                and (resolved := self.bindings.binding_scope(value.id, scope)) is not None
            ):
                if (created := self.bindings.objects.get((resolved, value.id))) is not None:
                    self.source.record_callee(created.func, configured_objects)

        for call, position in requested:
            scope = self.bindings.scopes.get(id(call), self.bindings.root)
            for entry in self._constructor_entries(call, position):
                self.entries.add(id(entry))
                select(entry, scope)
        # Whole-file scans run only for paths that need them, so resolving
        # one constructor costs its own registrations and reachable bodies.
        selected.update(self._decorated({line for _, line, decorated in registered if decorated}))
        for registration, _, decorated in registered:
            if registration is not None and not decorated and registration.args:
                select(registration.args[0], self.bindings.scopes.get(id(registration), self.bindings.root))

        # Follow direct calls into unambiguous lexical function bindings. Aliases,
        # attributes and imported implementations remain contextual observations.
        if dispatched:
            for node in self.bindings.nodes:
                if isinstance(node, ast.Call) and id(node) in dispatched and id(node) in self.bindings.live:
                    self.source.record_callee(node.func, configured_objects)
                    if isinstance(node.func, ast.Name):
                        select(node.func, self.bindings.scopes[id(node)])
        bodies = set(configured_objects)
        declarations: set[tuple[int, int]] = set()
        self.reach(selected.values(), bodies, declarations)
        return ToolRegions(tuple(sorted(bodies)), tuple(sorted(declarations)))

    def escaped_regions(self) -> list[tuple[int, int]]:
        """What local functions reach when code other than a resolved registration obtains them."""
        stored = {name for _, name in self.bindings.stores}

        called = {id(node.func) for node in self.bindings.nodes if isinstance(node, ast.Call)}
        called.update(
            id(decorator)
            for node in self.bindings.nodes
            if isinstance(node, (*_FUNCTIONS, ast.ClassDef))
            for decorator in node.decorator_list
        )
        roots: list[ast.AST] = []
        for node in self.bindings.nodes:
            self.bindings.flow.checkpoint()
            if id(node) not in self.bindings.live:
                continue
            scope = self.bindings.scopes[id(node)]
            if isinstance(node, ast.Lambda):
                if id(node) not in self.entries and id(node) not in called:
                    roots.append(node)
            elif isinstance(node, _FUNCTIONS):
                # A method runs wherever its object goes; a local decorator
                # receives the function itself.
                if isinstance(self.bindings.owners[scope], ast.ClassDef) or not all(
                    self.bindings.foreign(decorator, self.bindings.scopes[id(decorator)], stored)
                    for decorator in node.decorator_list
                ):
                    roots.append(node)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in _DYNAMIC_LOOKUPS and self.bindings.foreign(node, scope, stored):
                    return [(0, self.length)]
                if id(node) not in called and id(node) not in self.entries:
                    if (function := self.bindings.local_callable(node, scope)) is not None:
                        roots.append(function)
        bodies: set[tuple[int, int]] = set()
        declarations: set[tuple[int, int]] = set()
        self.reach(roots, bodies, declarations)
        return sorted(bodies | declarations)


def python_tool_regions(
    text: str,
    tree: ast.AST,
    constructors: list[tuple[ast.Call, int | None]],
    registrations: list[tuple[ast.Call | None, int, bool]],
    dispatch_calls: set[int],
    *,
    each: dict[int, ToolRegions] | None = None,
    escapes: list[tuple[int, int]] | None = None,
    duplicates: Collection[ast.Call] = (),
) -> ToolRegions:
    """Resolve literal registrations and uniquely named local helper calls.

    The caller supplies only import-bound constructors and registrations.
    Rebinding, wildcard imports, foreign scopes and unresolved tool collections
    establish no local body. AST traversal shares the source matching deadline.
    With ``each``, every constructor's own regions are also stored under
    ``id(call)``; literal collections still resolve against all constructors.
    Each function body is read once however many constructors reach it.

    ``escapes`` receives the regions of every local function that code other
    than a resolved tools entry or a direct call can obtain, with whatever it
    calls: a function passed to another call ('bind_tools([lookup])'),
    stored, returned or placed in a computed collection, a method or lambda
    (callable wherever its object goes), or a function a local decorator
    receives. ``globals()``, ``eval`` or ``exec`` reach any function, and
    make it the whole text. ``duplicates`` are constructions whose literal
    tools lists repeat a constructor's in the same scope; their entries are
    resolved registrations too.
    """
    if not constructors and not registrations and not dispatch_calls:
        return ToolRegions()
    graph = _ToolGraph(text, tree, constructors)
    if each is not None:
        # Resolve every constructor alone against the tables built once
        # above: separate identities must not repeat this whole-file pass.
        for call, position in constructors:
            each[id(call)] = graph.resolve([(call, position)], [], set())
    regions = graph.resolve(constructors, registrations, dispatch_calls)
    if escapes is not None:
        for call in duplicates:
            tools = next((keyword.value for keyword in call.keywords if keyword.arg == "tools"), None)
            if isinstance(tools, (ast.List, ast.Tuple)):
                graph.entries.update(id(entry) for entry in tools.elts)
        escapes.extend(graph.escaped_regions())
    return regions


_STORE_NODES = (
    *_FUNCTIONS,
    ast.ClassDef,
    ast.Name,
    ast.arg,
    ast.Import,
    ast.ImportFrom,
    ast.ExceptHandler,
    ast.MatchAs,
    ast.MatchStar,
    ast.MatchMapping,
    ast.Global,
    ast.Nonlocal,
)
_LEAF_AST_NODES = (
    ast.Constant,
    ast.expr_context,
    ast.operator,
    ast.unaryop,
    ast.boolop,
    ast.cmpop,
    ast.alias,
)
_SKIP_VISIT_NODES = (*_LEAF_AST_NODES, ast.Name)
_COMPREHENSION_NODES = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_LOCAL_BINDING_NODES = (
    *_FUNCTIONS,
    ast.ClassDef,
    ast.Lambda,
    *_COMPREHENSION_NODES,
    ast.Name,
    ast.ExceptHandler,
    ast.MatchAs,
    ast.MatchStar,
    ast.MatchMapping,
    ast.Import,
    ast.ImportFrom,
)


def _site_names_for_node(item: ast.AST) -> tuple[list[str], bool]:
    if isinstance(item, ast.Name):
        return ([item.id], False) if isinstance(item.ctx, (ast.Store, ast.Del)) else ([], False)
    if isinstance(item, (*_FUNCTIONS, ast.ClassDef)):
        return [item.name], False
    if isinstance(item, (ast.Import, ast.ImportFrom)):
        star = any(alias.name == "*" for alias in item.names)
        return [alias.asname or alias.name.split(".")[0] for alias in item.names], star
    if isinstance(item, ast.arg):
        return [item.arg], False
    if isinstance(item, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and item.name:
        return [item.name], False
    if isinstance(item, ast.MatchMapping) and item.rest:
        return [item.rest], False
    if isinstance(item, (ast.Global, ast.Nonlocal)):
        return list(item.names), False
    return [], False


def module_binding_sites(node: ast.Module) -> tuple[dict[str, list[tuple[int, int]]], bool]:
    """Collect ``(lineno, col_offset)`` binding sites across ``node`` and whether ``*`` is imported."""
    sites: dict[str, list[tuple[int, int]]] = {}
    star = False
    for item in ast.walk(node):
        if not isinstance(item, _STORE_NODES):
            continue
        names, has_star = _site_names_for_node(item)
        star = star or has_star
        for name in names:
            sites.setdefault(name, []).append((item.lineno, item.col_offset))
    return sites, star


def _record_local_binding(item: ast.AST, locals_: dict[str, Any]) -> bool:
    """Record local name bindings on ``item``; return ``True`` when children should not be descended."""
    if isinstance(item, (*_FUNCTIONS, ast.ClassDef)):
        locals_[item.name] = None
        return True
    if isinstance(item, ast.Lambda):
        return True
    if isinstance(item, _COMPREHENSION_NODES):
        for expression in ast.walk(item):
            if isinstance(expression, ast.NamedExpr) and isinstance(expression.target, ast.Name):
                locals_[expression.target.id] = None
        return True
    if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
        locals_[item.id] = None
    elif isinstance(item, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and item.name:
        locals_[item.name] = None
    elif isinstance(item, ast.MatchMapping) and item.rest:
        locals_[item.rest] = None
    elif isinstance(item, (ast.Import, ast.ImportFrom)):
        for alias in item.names:
            locals_[alias.asname or alias.name.split(".")[0]] = None
    return False


def collect_function_locals(body: Sequence[ast.AST], locals_: dict[str, Any]) -> None:
    """Populate ``locals_`` with names bound directly inside a function or lambda ``body``."""
    pending = list(body)
    append = pending.append
    while pending:
        item = pending.pop()
        if isinstance(item, _LEAF_AST_NODES):
            continue
        if isinstance(item, _LOCAL_BINDING_NODES) and _record_local_binding(item, locals_):
            continue
        for child in ast.iter_child_nodes(item):
            if not isinstance(child, _LEAF_AST_NODES):
                append(child)
