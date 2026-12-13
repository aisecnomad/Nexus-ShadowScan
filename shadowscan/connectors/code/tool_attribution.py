"""Narrow connections between Python agent registrations and local tool bodies.

This is a static registration check, not an execution attestation or general
call-graph analysis. Only unambiguous same-scope function names and literal
tool collections qualify. Imported, aliased or dynamically assembled tools
remain opaque; their configured tool-use evidence is retained by the binder.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass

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


def _constructor_tools_arg(call: ast.Call, position: int | None) -> ast.AST | None:
    """Extract the literal ``tools`` keyword or positional argument from a constructor call."""
    keywords = [keyword.arg for keyword in call.keywords]
    if None in keywords or len(set(keywords)) != len(keywords):
        return None
    value: ast.AST | None = next((keyword.value for keyword in call.keywords if keyword.arg == "tools"), None)
    if value is None and position is not None and len(call.args) > position:
        if not any(isinstance(argument, ast.Starred) for argument in call.args[: position + 1]):
            value = call.args[position]
    return value


def _collection_entries(value: ast.AST | None) -> Iterable[ast.AST]:
    """Yield elements of a literal sequence, set, or string-keyed dict."""
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        return value.elts
    if isinstance(value, ast.Dict) and all(key is not None for key in value.keys):
        return value.values
    return ()


class _ToolRegionAnalyzer:
    """Single-file lexical scope and local-callable reachability index."""

    def __init__(
        self,
        text: str,
        tree: ast.AST,
        constructors: list[tuple[ast.Call, int | None]],
    ) -> None:
        self.text = text
        self.tree = tree
        self.scopes: dict[int, int] = {}
        self.stores: Counter[tuple[int, str]] = Counter()
        self.definitions: dict[tuple[int, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.objects: dict[tuple[int, str], ast.Call] = {}
        self.wildcards: set[int] = set()
        self.imported: set[tuple[int, str]] = set()
        self.redirects: dict[int, set[str]] = {}
        self.globals_: dict[int, set[str]] = {}
        self.parents: dict[int, int | None] = {id(tree): None}
        self.owners: dict[int, ast.AST] = {id(tree): tree}
        self.evaluation_scopes: dict[int, int] = {}
        self.live: set[int] = set()
        self.nodes: list[ast.AST] = []
        self.outcomes: dict[int, frozenset[str]] = {}
        self.control_steps = 0

        self._index_tree()

        # A global/nonlocal write can replace an outer helper through a separate
        # function call. Without executing that call, every same-spelled binding
        # must remain opaque. Read-only declarations do not invalidate a helper.
        self.uncertain = {
            name for scope, names in self.redirects.items() for name in names if self.stores[scope, name]
        }
        self.lines = python_source_lines(text)
        self.offsets = [0]
        for line in self.lines:
            self.offsets.append(self.offsets[-1] + len(line))
        self.literals = python_provider_tool_literals(
            tree,
            {id(call) for call, _ in constructors},
            {id(call): position for call, position in constructors if position is not None},
        )
        self.walks: dict[int, _Walk] = {}
        # Tools entries that a resolved registration accounts for; any other
        # reference to a local function lets other code obtain it (``escapes``).
        self.entries: set[int] = set()

    def _control_checkpoint(self) -> None:
        self.control_steps += 1
        if self.control_steps % 256 == 0:
            pattern_timeout()

    def _block_outcomes(self, statements: list[ast.stmt]) -> set[str]:
        result = {"next"}
        for statement in statements:
            self._control_checkpoint()
            if "next" not in result:
                break
            result.remove("next")
            result.update(self._statement_outcomes(statement))
        return result

    def _try_outcomes(self, statement: ast.Try) -> set[str]:
        result = self._block_outcomes(statement.body)
        if "next" in result:
            result.remove("next")
            result.update(self._block_outcomes(statement.orelse))
        # Implicit exceptions can enter any handler, even when the body
        # has a return. Do not assume exception types or handler selection.
        for handler in statement.handlers:
            result.update(self._block_outcomes(handler.body))
        final = self._block_outcomes(statement.finalbody)
        return (result if "next" in final else set()) | (final - {"next"})

    def _statement_outcomes(self, statement: ast.stmt) -> frozenset[str]:
        if id(statement) in self.outcomes:
            return self.outcomes[id(statement)]
        result: set[str] = {"next"}
        if isinstance(statement, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            result = {type(statement).__name__.lower()}
        elif isinstance(statement, ast.If):
            if isinstance(statement.test, ast.Constant):
                result = self._block_outcomes(statement.body if statement.test.value else statement.orelse)
            else:
                result = self._block_outcomes(statement.body) | self._block_outcomes(statement.orelse)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            result = self._block_outcomes(statement.body)
            if "raise" in result:
                result.add("next")  # A context manager can suppress an exception.
        elif isinstance(statement, ast.Try):
            result = self._try_outcomes(statement)
        self.outcomes[id(statement)] = frozenset(result)
        return self.outcomes[id(statement)]

    def _unreachable_children(self, node: ast.AST) -> set[int]:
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
                self._control_checkpoint()
                if not continuing:
                    unreachable.add(id(statement))
                else:
                    continuing = "next" in self._statement_outcomes(statement)
        return unreachable

    def _record_binding(self, node: ast.AST, scope: int, active: bool) -> None:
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
            self._record_import(node, scope)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            self.stores[scope, node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self.stores[scope, node.rest] += 1
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.redirects.setdefault(scope, set()).update(node.names)
            if isinstance(node, ast.Global):
                self.globals_.setdefault(scope, set()).update(node.names)

    def _record_import(self, node: ast.Import | ast.ImportFrom, scope: int) -> None:
        for alias in node.names:
            if alias.name == "*":
                self.wildcards.add(scope)
            bound = alias.asname or alias.name.split(".", 1)[0]
            self.stores[scope, bound] += 1
            self.imported.add((scope, bound))

    def _record_assigned_object(self, node: ast.AST, scope: int, active: bool) -> None:
        if not active:
            return
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            self.objects[scope, node.targets[0].id] = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            self.objects[scope, node.target.id] = node.value

    def _record_scope(self, node: ast.AST, scope: int) -> int:
        if not isinstance(node, _SCOPES):
            return scope
        child_scope = id(node)
        parent_scope = scope
        while isinstance(self.owners[parent_scope], ast.ClassDef):
            parent_scope = self.parents[parent_scope] or id(self.tree)
        self.parents[child_scope] = parent_scope
        self.owners[child_scope] = node
        if isinstance(node, (*_FUNCTIONS, ast.Lambda)):
            self._record_eval_scopes(node, scope)
        return child_scope

    def _record_eval_scopes(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, scope: int
    ) -> None:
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

    def _enqueue_children(
        self,
        pending: list[tuple[ast.AST, int, bool]],
        node: ast.AST,
        child_scope: int,
        active: bool,
    ) -> None:
        unreachable = self._unreachable_children(node)
        dead: list[ast.stmt] = []
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
            dead = node.orelse if node.test.value else node.body
        elif isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and not node.test.value:
            dead = node.body
        for child in ast.iter_child_nodes(node):
            child_active = active and id(child) not in unreachable and child not in dead
            pending.append((child, child_scope, child_active))

    def _index_tree(self) -> None:
        pending: list[tuple[ast.AST, int, bool]] = [(self.tree, id(self.tree), True)]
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
            self._record_assigned_object(node, scope, active)
            child_scope = self._record_scope(node, scope)
            self._enqueue_children(pending, node, child_scope, active)

    def _binding_scope(self, name: str, scope: int) -> int | None:
        if name in self.uncertain:
            return None
        current: int | None = scope
        while current is not None:
            if current in self.wildcards:
                return None
            if name in self.globals_.get(current, ()) and current != id(self.tree):
                current = id(self.tree)
                continue
            if self.stores[current, name]:
                return current if self.stores[current, name] == 1 else None
            current = self.parents.get(current)
        return None

    def _offset(self, line: int, column: int) -> int:
        # Python AST columns count UTF-8 bytes; matcher offsets count characters.
        return self.offsets[line - 1] + len(self.lines[line - 1].encode()[:column].decode())

    def _span(self, node: ast.AST) -> tuple[int, int]:
        return (
            self._offset(node.lineno, node.col_offset),  # type: ignore[attr-defined]
            self._offset(node.end_lineno, node.end_col_offset),  # type: ignore[attr-defined]
        )

    def _callee_span(self, node: ast.AST) -> tuple[int, int] | None:
        """Keep invoked names without enclosing deferred callback bodies."""
        if isinstance(node, ast.Name):
            return self._span(node)
        if isinstance(node, ast.Attribute):
            root: ast.AST = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                return self._span(node)
            end = self._span(node)[1]
            return end - len(node.attr), end
        if isinstance(node, ast.Subscript):
            return self._callee_span(node.value)
        return None

    def _record_callee(self, node: ast.AST, regions: list[tuple[int, int]]) -> None:
        if (region := self._callee_span(node)) is not None:
            regions.append(region)

    def _local_callable(self, value: ast.AST, scope: int) -> ast.AST | None:
        """The lambda, or the uniquely bound local function, that ``value`` denotes."""
        if isinstance(value, ast.Lambda):
            return value
        if isinstance(value, ast.Name) and (resolved := self._binding_scope(value.id, scope)) is not None:
            return self.definitions.get((resolved, value.id))
        return None

    def _enqueue_deferred_callable(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
        body: list[ast.AST],
        callees: list[ast.AST],
    ) -> None:
        # Creating a deferred function still evaluates its defaults
        # and decorators. Its uncalled body remains contextual.
        body.extend(node.args.defaults)
        body.extend(default for default in node.args.kw_defaults if default is not None)
        if isinstance(node, _FUNCTIONS):
            body.extend(node.decorator_list)
            for decorator in node.decorator_list:
                if isinstance(decorator, (ast.Name, ast.Lambda)) and (
                    chosen := self._local_callable(decorator, self.scopes[id(decorator)])
                ):
                    callees.append(chosen)

    def _walk(self, function: ast.AST) -> _Walk:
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
            declarations.extend(
                (max(0, self._span(decorator)[0] - 1), self._span(decorator)[1])
                for decorator in function.decorator_list
            )
            body: list[ast.AST] = list(function.body)
        else:
            assert isinstance(function, ast.Lambda)
            body = [function.body]
        while body:
            node = body.pop()
            pattern_timeout()
            if id(node) not in self.live:
                continue
            if isinstance(node, (*_FUNCTIONS, ast.Lambda)):
                self._enqueue_deferred_callable(node, body, callees)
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
                self._record_callee(node.func, bodies)
                if isinstance(node.func, (ast.Name, ast.Lambda)) and (
                    chosen := self._local_callable(node.func, self.scopes[id(node)])
                ):
                    callees.append(chosen)
            body.extend(ast.iter_child_nodes(node))
        self.walks[id(function)] = (tuple(bodies), tuple(declarations), tuple(callees))
        return self.walks[id(function)]

    def _reach(
        self,
        functions: Iterable[ast.AST],
        bodies: set[tuple[int, int]],
        declarations: set[tuple[int, int]],
    ) -> None:
        """Add what ``functions`` and the local functions they call reach."""
        queue = list(functions)
        visited: set[int] = set()
        while queue:
            function = queue.pop()
            if id(function) in visited:
                continue
            visited.add(id(function))
            own_bodies, own_declarations, callees = self._walk(function)
            bodies.update(own_bodies)
            declarations.update(own_declarations)
            queue.extend(callees)

    def _select(
        self,
        value: ast.AST | None,
        scope: int,
        selected: dict[int, ast.AST],
        configured_objects: list[tuple[int, int]],
    ) -> None:
        if isinstance(value, ast.Call):
            self._record_callee(value.func, configured_objects)
        elif value is not None and (function := self._local_callable(value, scope)) is not None:
            selected[id(function)] = function
        elif isinstance(value, ast.Name) and (resolved := self._binding_scope(value.id, scope)) is not None:
            if (created := self.objects.get((resolved, value.id))) is not None:
                self._record_callee(created.func, configured_objects)

    def _select_constructors(
        self,
        requested: list[tuple[ast.Call, int | None]],
        selected: dict[int, ast.AST],
        configured_objects: list[tuple[int, int]],
    ) -> None:
        for call, position in requested:
            value = _constructor_tools_arg(call, position)
            if isinstance(value, ast.Name):
                value = self.literals.get(id(call), {}).get(value.id)
            scope = self.scopes.get(id(call), id(self.tree))
            for entry in _collection_entries(value):
                self.entries.add(id(entry))
                self._select(entry, scope, selected, configured_objects)

    def _select_registrations(
        self,
        registered: list[tuple[ast.Call | None, int, bool]],
        selected: dict[int, ast.AST],
        configured_objects: list[tuple[int, int]],
    ) -> None:
        # Whole-file scans run only for paths that need them, so resolving
        # one constructor costs its own registrations and reachable bodies.
        decorator_lines = {line for _, line, decorated in registered if decorated}
        if decorator_lines:
            for node in self.nodes:
                if (
                    isinstance(node, _FUNCTIONS)
                    and id(node) in self.live
                    and any(decorator.lineno in decorator_lines for decorator in node.decorator_list)
                ):
                    selected[id(node)] = node
        for registration, _, decorated in registered:
            if registration is not None and not decorated and registration.args:
                self._select(
                    registration.args[0],
                    self.scopes.get(id(registration), id(self.tree)),
                    selected,
                    configured_objects,
                )

    def _select_dispatched(
        self,
        dispatched: set[int],
        selected: dict[int, ast.AST],
        configured_objects: list[tuple[int, int]],
    ) -> None:
        # Follow direct calls into unambiguous lexical function bindings. Aliases,
        # attributes and imported implementations remain contextual observations.
        if not dispatched:
            return
        for node in self.nodes:
            if isinstance(node, ast.Call) and id(node) in dispatched and id(node) in self.live:
                self._record_callee(node.func, configured_objects)
                if isinstance(node.func, ast.Name):
                    self._select(node.func, self.scopes[id(node)], selected, configured_objects)

    def resolve(
        self,
        requested: list[tuple[ast.Call, int | None]],
        registered: list[tuple[ast.Call | None, int, bool]],
        dispatched: set[int],
    ) -> ToolRegions:
        selected: dict[int, ast.AST] = {}
        configured_objects: list[tuple[int, int]] = []
        self._select_constructors(requested, selected, configured_objects)
        self._select_registrations(registered, selected, configured_objects)
        self._select_dispatched(dispatched, selected, configured_objects)
        bodies = set(configured_objects)
        declarations: set[tuple[int, int]] = set()
        self._reach(selected.values(), bodies, declarations)
        return ToolRegions(tuple(sorted(bodies)), tuple(sorted(declarations)))

    def _is_foreign(self, expression: ast.AST, scope: int, stored: set[str]) -> bool:
        """Whether an expression's root name is imported or a builtin, not local code."""
        while isinstance(expression, (ast.Call, ast.Attribute, ast.Subscript)):
            expression = expression.func if isinstance(expression, ast.Call) else expression.value
        if not isinstance(expression, ast.Name):
            return False
        if (resolved := self._binding_scope(expression.id, scope)) is not None:
            return (resolved, expression.id) in self.imported
        return not self.wildcards and expression.id not in stored

    def _called_nodes(self) -> set[int]:
        called = {id(node.func) for node in self.nodes if isinstance(node, ast.Call)}
        called.update(
            id(decorator)
            for node in self.nodes
            if isinstance(node, (*_FUNCTIONS, ast.ClassDef))
            for decorator in node.decorator_list
        )
        return called

    def escaped_regions(self) -> list[tuple[int, int]]:
        """What local functions reach when code other than a resolved registration obtains them."""
        stored = {name for _, name in self.stores}
        called = self._called_nodes()
        roots: list[ast.AST] = []
        for node in self.nodes:
            self._control_checkpoint()
            if id(node) not in self.live:
                continue
            scope = self.scopes[id(node)]
            if isinstance(node, ast.Lambda):
                if id(node) not in self.entries and id(node) not in called:
                    roots.append(node)
            elif isinstance(node, _FUNCTIONS):
                # A method runs wherever its object goes; a local decorator
                # receives the function itself.
                if isinstance(self.owners[scope], ast.ClassDef) or not all(
                    self._is_foreign(decorator, self.scopes[id(decorator)], stored)
                    for decorator in node.decorator_list
                ):
                    roots.append(node)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in _DYNAMIC_LOOKUPS and self._is_foreign(node, scope, stored):
                    return [(0, len(self.text))]
                if id(node) not in called and id(node) not in self.entries:
                    if (function := self._local_callable(node, scope)) is not None:
                        roots.append(function)
        bodies: set[tuple[int, int]] = set()
        declarations: set[tuple[int, int]] = set()
        self._reach(roots, bodies, declarations)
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
    analyzer = _ToolRegionAnalyzer(text, tree, constructors)
    if each is not None:
        # Resolve every constructor alone against the tables built once
        # above: separate identities must not repeat this whole-file pass.
        for call, position in constructors:
            each[id(call)] = analyzer.resolve([(call, position)], [], set())
    regions = analyzer.resolve(constructors, registrations, dispatch_calls)
    if escapes is not None:
        for call in duplicates:
            tools = next((keyword.value for keyword in call.keywords if keyword.arg == "tools"), None)
            if isinstance(tools, (ast.List, ast.Tuple)):
                analyzer.entries.update(id(entry) for entry in tools.elts)
        escapes.extend(analyzer.escaped_regions())
    return regions
