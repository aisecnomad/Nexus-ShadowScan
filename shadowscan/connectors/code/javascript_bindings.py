"""Conservative JavaScript/TypeScript lexical import, declaration-shadow, and call bindings."""

from __future__ import annotations

import re
import sys
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Collection, Sequence
from dataclasses import replace

import regex

from shadowscan.connectors.code.genkit_semantics import genkit_tool_registration
from shadowscan.connectors.code.javascript_imports import JavascriptToolResolver, ToolExport
from shadowscan.connectors.code.javascript_reachability import (
    _TOKEN,
    JavascriptReachabilityLimit,
    _Token,
    javascript_dead_ranges,
)
from shadowscan.connectors.code.javascript_reachability import (
    MAX_NESTING as MAX_JAVASCRIPT_NESTING,
)
from shadowscan.connectors.code.source_bindings import SourceBinding as _Binding
from shadowscan.connectors.code.source_bindings import SourceCall as _Call
from shadowscan.connectors.code.source_ranges import _LookaheadBudget, _type_arguments_end
from shadowscan.connectors.code.vercel_tools import executable_vercel_tool
from shadowscan.signatures.matcher import MatchTimeoutError, pattern_timeout
from shadowscan.utils.text import line_counter

_PARENTHESIS = re.compile(r"[()]")
_DEFAULT_MAX_BOUND_CALLS = 2048
_DEFAULT_MAX_CALL_TEXT = 65_536
_DEFAULT_MAX_DECLARATION_TOKENS = 50_000


def _sem_attr(name: str, default: object) -> object:
    sem = sys.modules.get("shadowscan.connectors.code.source_semantics")
    return getattr(sem, name, default)


def _sem_int(name: str, default: int) -> int:
    value = _sem_attr(name, default)
    return value if isinstance(value, int) else default


def _active_pattern_timeout() -> float:
    fn = _sem_attr("pattern_timeout", pattern_timeout)
    if callable(fn):
        return float(fn())
    return pattern_timeout()


def _budget_exceeded(message: str) -> MatchTimeoutError:
    exc_cls = _sem_attr("SourceBudgetExceeded", MatchTimeoutError)
    if isinstance(exc_cls, type) and issubclass(exc_cls, MatchTimeoutError):
        return exc_cls(message)
    return MatchTimeoutError(message)


def _symbol_tail(symbol: str) -> str:
    parts = symbol.split(".")
    return ".".join(parts[-2:]) if len(parts) > 1 and parts[-2][:1].isupper() else parts[-1]


def _collect_javascript_imports(
    text: str,
    excluded: Callable[[int], bool],
) -> tuple[
    dict[str, _Binding],
    dict[str, int],
    list[tuple[_Binding, int]],
    list[int],
    list[tuple[int, int]],
]:
    bindings: dict[str, _Binding] = {}
    binding_positions: dict[str, int] = {}
    imports: list[tuple[_Binding, int]] = []
    import_positions: list[int] = []
    declaration_spans: list[tuple[int, int]] = []

    def bind(name: str, module: str, symbol: str, line: int, position: int) -> None:
        if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
            bindings[name] = _Binding(module, symbol)
            binding_positions[name] = position
            imports.append((bindings[name], line))
            import_positions.append(position)

    es_rx = regex.compile(r"\bimport\s+(?!type\b)([^;]{1,2000}?)\s+from\s*(['\"])([^'\"\r\n]{1,240})\2")
    line_at = line_counter(text)
    for match in es_rx.finditer(text, timeout=_active_pattern_timeout(), concurrent=False):
        if excluded(match.start()):
            continue
        spec, module = match.group(1), match.group(3)
        line = line_at(match.start())
        declaration_spans.append(match.span())
        _bind_es_import_spec(spec, module, line, match.start(), bind)

    cjs_rx = regex.compile(
        r"\b(?:const|let|var)\s+([\w$]+|\{[^}\r\n]{1,1000}\})\s*=\s*"
        r"require\s*\(\s*(['\"])([^'\"\r\n]{1,240})\2\s*\)"
    )
    for match in cjs_rx.finditer(text, timeout=_active_pattern_timeout(), concurrent=False):
        if excluded(match.start()):
            continue
        spec, module = match.group(1), match.group(3)
        line = line_at(match.start())
        declaration_spans.append(match.span())
        if spec.startswith("{"):
            for item in spec[1:-1].split(","):
                parts = [part.strip() for part in item.split(":")]
                bind(parts[-1], module, parts[0], line, match.start())
        else:
            bind(spec, module, "", line, match.start())
    return bindings, binding_positions, imports, import_positions, declaration_spans


def _bind_es_import_spec(
    spec: str,
    module: str,
    line: int,
    offset: int,
    bind: Callable[[str, str, str, int, int], None],
) -> None:
    namespace = re.search(r"\*\s+as\s+([\w$]+)", spec)
    if namespace:
        bind(namespace.group(1), module, "", line, offset)
    named = re.search(r"\{([^}]+)\}", spec)
    if named:
        for item in named.group(1).split(","):
            parts = re.split(r"\s+as\s+", item.strip())
            if parts and not parts[0].startswith("type "):
                bind(parts[-1], module, parts[0], line, offset)
    default = re.match(r"\s*([A-Za-z_$][\w$]*)\s*(?:,|$)", spec)
    if default:
        bind(default.group(1), module, "default", line, offset)


def _prune_dead_javascript(
    text: str,
    masked: str,
    ignored: list[tuple[int, int]],
    bindings: dict[str, _Binding],
    binding_positions: dict[str, int],
    imports: list[tuple[_Binding, int]],
    import_positions: list[int],
) -> tuple[str, dict[str, _Binding], list[tuple[_Binding, int]]]:
    try:
        dead = javascript_dead_ranges(text, masked, ignored)
    except JavascriptReachabilityLimit as exc:
        raise _budget_exceeded(str(exc)) from exc
    dead_starts = [start for start, _ in dead]

    def unreachable(position: int) -> bool:
        branch = bisect_right(dead_starts, position) - 1
        return branch >= 0 and position < dead[branch][1]

    live_bindings = {
        name: binding for name, binding in bindings.items() if not unreachable(binding_positions[name])
    }
    live_imports = [
        imported
        for imported, position in zip(imports, import_positions, strict=True)
        if not unreachable(position)
    ]
    live_masked = _javascript_mask(masked, dead)
    return live_masked, live_bindings, live_imports


def _javascript_bindings(
    text: str,
    ignored: list[tuple[int, int]],
    relevant: Callable[[_Binding], bool] | None = None,
    resolve_tool: JavascriptToolResolver | None = None,
) -> tuple[list[_Call], list[tuple[_Binding, int]]]:
    starts = [start for start, _ in ignored]

    def excluded(offset: int) -> bool:
        pos = bisect_right(starts, offset) - 1
        return pos >= 0 and offset < ignored[pos][1]

    bindings, binding_positions, imports, import_positions, declaration_spans = _collect_javascript_imports(
        text, excluded
    )
    if relevant is not None:
        bindings = {name: binding for name, binding in bindings.items() if relevant(binding)}
        if not bindings and bool(_sem_attr("_GATE_BINDERS", True)):
            return [], imports

    masked = _javascript_mask(text, ignored)
    shadow_masked = masked
    if bindings:
        masked, bindings, imports = _prune_dead_javascript(
            text, masked, ignored, bindings, binding_positions, imports, import_positions
        )
    drop_fn = _sem_attr("_drop_uncertain_bindings", _drop_uncertain_bindings)
    if callable(drop_fn):
        drop_fn(bindings, shadow_masked, declaration_spans)
    else:
        _drop_uncertain_bindings(bindings, shadow_masked, declaration_spans)
    calls = _javascript_calls(text, masked, bindings)
    calls = _with_imported_tools(calls, text, shadow_masked, masked, declaration_spans, resolve_tool)
    calls.extend(_javascript_genkit_calls(text, masked, calls))
    max_calls = _sem_int("MAX_BOUND_CALLS", _DEFAULT_MAX_BOUND_CALLS)
    if len(calls) > max_calls:
        raise _budget_exceeded("source binding call limit exceeded")
    return calls, imports


def _with_imported_tools(
    calls: list[_Call],
    text: str,
    masked: str,
    live_masked: str,
    declaration_spans: list[tuple[int, int]],
    resolve: JavascriptToolResolver | None,
) -> list[_Call]:
    if resolve is None:
        return calls
    tools = tuple(_javascript_tool_bindings(text, masked, live_masked, declaration_spans, resolve))
    return [replace(call, imported_tools=tools) for call in calls]


def _javascript_tool_bindings(
    text: str,
    masked: str,
    live_masked: str,
    declaration_spans: list[tuple[int, int]],
    resolve: JavascriptToolResolver,
) -> dict[str, _Binding]:
    """Named ES imports surviving the same conservative shadow checks as SDK imports."""
    bindings: dict[str, _Binding] = {}
    for start, end in declaration_spans:
        if not live_masked[start:end].lstrip().startswith("import"):
            continue
        statement = text[start:end]
        match = re.fullmatch(r"import\s*\{([^}]+)\}\s+from\s*(['\"])([^'\"]+)\2", statement)
        if match is None:
            continue
        for spec in match[1].split(","):
            named = re.fullmatch(r"\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*", spec)
            if named is not None:
                bindings[named[2] or named[1]] = _Binding(match[3], named[1])
    bindings = {
        name: binding for name, binding in bindings.items() if resolve(binding.module, binding.symbol)
    }
    drop_fn = _sem_attr("_drop_uncertain_bindings", _drop_uncertain_bindings)
    if callable(drop_fn):
        drop_fn(bindings, masked, declaration_spans)
    else:
        _drop_uncertain_bindings(bindings, masked, declaration_spans)
    return bindings


def _javascript_mask(text: str, ignored: list[tuple[int, int]]) -> str:
    pieces: list[str] = []
    previous = 0
    for start, end in ignored:
        pieces.extend((text[previous:start], re.sub(r"[^\r\n]", " ", text[start:end])))
        previous = end
    pieces.append(text[previous:])
    return "".join(pieces)


def _javascript_module_statements(masked: str) -> list[tuple[int, int]]:
    """Complete top-level statements only; brackets never acquire module scope."""
    max_tokens = _sem_int("MAX_DECLARATION_TOKENS", _DEFAULT_MAX_DECLARATION_TOKENS)
    spans: list[tuple[int, int]] = []
    stack: list[str] = []
    start = 0
    for count, token in enumerate(_TOKEN.finditer(masked)):
        if count >= max_tokens:
            raise _budget_exceeded("JavaScript imported-tool token budget exceeded")
        if not count % 256:
            _active_pattern_timeout()
        char = token.group()
        if char in {"(", "[", "{"}:
            stack.append({"(": ")", "[": "]", "{": "}"}[char])
        elif char in {")", "]", "}"}:
            if not stack or stack.pop() != char:
                return []
        elif char == ";" and not stack:
            spans.append((start, token.start()))
            start = token.end()
    if not stack and masked[start:].strip():
        spans.append((start, len(masked)))
    return spans


def javascript_tool_exports(text: str, ignored: list[tuple[int, int]]) -> dict[str, ToolExport]:
    """Named module exports with a directly proven executable callback or a static re-export."""
    if not re.search(r"\bexport\s*(?:const\b|\{)", text):
        return {}
    calls, _ = _javascript_bindings(text, ignored, lambda binding: binding.module == "ai")
    factories = {call.start: call for call in calls if call.binding.symbol == "tool" and not call.partial}
    masked = _javascript_mask(text, ignored)
    exports: dict[str, ToolExport] = {}
    for start, end in _javascript_module_statements(masked):
        declaration = re.match(r"\s*export\s+const\s+([A-Za-z_$][\w$]*)\s*=\s*", masked[start:end])
        if declaration is not None:
            name = declaration[1]
            expression = start + declaration.end()
            call = factories.get(expression)
            helpers = call.tool_factories if call is not None and not masked[call.end : end].strip() else ()
            valid = executable_vercel_tool(text[expression:end], masked[expression:end], helpers)
            exports[name] = (
                valid and name not in exports and _javascript_export_unshadowed(name, masked, start, end)
            )
        else:
            _javascript_reexports(text, masked, start, end, exports)
    return exports


def _javascript_export_unshadowed(name: str, masked: str, start: int, end: int) -> bool:
    binding = {name: _Binding("", "")}
    drop_fn = _sem_attr("_drop_uncertain_bindings", _drop_uncertain_bindings)
    if callable(drop_fn):
        drop_fn(binding, masked, [(start, end)])
    else:
        _drop_uncertain_bindings(binding, masked, [(start, end)])
    return name in binding


def _javascript_reexports(
    text: str, masked: str, start: int, end: int, exports: dict[str, ToolExport]
) -> None:
    if not re.match(r"\s*export\s*\{", masked[start:end]):
        return
    statement = re.fullmatch(r"\s*export\s*\{([^}]+)\}\s+from\s*(['\"])([^'\"\r\n]+)\2\s*", text[start:end])
    if statement is None:
        return
    for spec in statement[1].split(","):
        named = re.fullmatch(r"\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*", spec)
        if named is not None:
            name = named[2] or named[1]
            exports[name] = (statement[3], named[1]) if name not in exports else False


def _javascript_assignment(masked: str, call: _Call) -> tuple[str, tuple[int, int]] | None:
    """Recognize a complete direct initializer at an explicit statement boundary."""
    base = max(0, call.start - 2000)
    prefix = masked[base : call.start]
    match = re.search(
        r"(?:^|;)\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)"
        r"\s*(?::[^;={}\n]{1,500})?\s*=\s*$",
        prefix,
    )
    if (
        match is None
        or base > 0
        and match.start() == 0
        and prefix[0] != ";"
        or not re.match(r"\s*(?:;|$)", masked[call.end :])
    ):
        return None
    start = base + match.start(1)
    return match[1], (start, call.end)


def _javascript_standalone_call(masked: str, call: _Call) -> bool:
    """Whether the entire module statement is this call, without an enclosing expression."""
    base = max(0, call.start - 2000)
    prefix = masked[base : call.start]
    match = re.search(r"(?:^|;)\s*(?:await\s+)?$", prefix)
    return bool(
        match is not None
        and (base == 0 or match.start() > 0 or prefix[0] == ";")
        and re.match(r"\s*(?:;|$)", masked[call.end :])
    )


def _javascript_module_level(masked: str, offset: int) -> bool:
    """Reject bindings inside functions, branches, blocks or callback bodies."""
    prefix = masked[:offset]
    return prefix.count("{") == prefix.count("}")


def _javascript_genkit_calls(text: str, masked: str, initial: list[_Call]) -> list[_Call]:
    """Follow stable module-level Genkit instances and their registered tool callbacks."""
    drop_fn = _sem_attr("_drop_uncertain_bindings", _drop_uncertain_bindings)
    drop = drop_fn if callable(drop_fn) else _drop_uncertain_bindings
    instances: dict[str, _Binding] = {}
    created: dict[str, int] = {}
    declarations: list[tuple[int, int]] = []
    duplicates: set[str] = set()
    for call in initial:
        if (
            call.binding.module not in {"genkit", "genkit/beta"}
            or _symbol_tail(call.binding.symbol) != "genkit"
        ):
            continue
        assigned = _javascript_assignment(masked, call)
        if assigned is None:
            continue
        name, span = assigned
        if not _javascript_module_level(masked, span[0]):
            continue
        if name in instances:
            duplicates.add(name)
        instances[name] = _Binding(call.binding.module, "Genkit", constructed=True)
        created[name] = call.end
        declarations.append(span)
    for name in duplicates:
        instances.pop(name, None)
    drop(instances, masked, declarations)
    calls = [
        call for call in _javascript_calls(text, masked, instances) if call.start >= created[call.receiver]
    ]
    registrations, variables = _collect_genkit_tool_registrations(masked, calls, drop)
    return [
        replace(
            call,
            genkit_tools=tuple(
                sorted(
                    {
                        value
                        for registration, name, variable, _ in registrations
                        if registration.receiver == call.receiver and registration.end <= call.start
                        for value in (
                            "name:" + name,
                            "variable:" + variable
                            if variable is not None and variable in variables
                            else None,
                        )
                        if value is not None
                    }
                )
            ),
        )
        for call in calls
    ]


def _collect_genkit_tool_registrations(
    masked: str,
    calls: list[_Call],
    drop: Callable[[dict[str, _Binding], str, list[tuple[int, int]]], object],
) -> tuple[list[tuple[_Call, str, str | None, tuple[int, int] | None]], dict[str, _Binding]]:
    registrations: list[tuple[_Call, str, str | None, tuple[int, int] | None]] = []
    variables: dict[str, _Binding] = {}
    variable_declarations: list[tuple[int, int]] = []
    duplicate_variables: set[str] = set()
    for call in calls:
        if call.binding.symbol != "Genkit.defineTool" or not _javascript_module_level(masked, call.start):
            continue
        registered = genkit_tool_registration(call.arguments, call.structural_arguments)
        if registered is None:
            continue
        assigned = _javascript_assignment(masked, call)
        if assigned is None and not _javascript_standalone_call(masked, call):
            continue
        variable, registration_span = assigned if assigned is not None else (None, None)
        registrations.append((call, registered, variable, registration_span))
        if variable is not None and registration_span is not None:
            if variable in variables:
                duplicate_variables.add(variable)
            variables[variable] = call.binding
            variable_declarations.append(registration_span)
    for variable in duplicate_variables:
        variables.pop(variable, None)
    drop(variables, masked, variable_declarations)
    return registrations, variables


class _JavascriptDeclarations:
    """Read binding patterns, never their property keys or initializer references."""

    def __init__(self, masked: str, declarations: Sequence[tuple[int, int]] = ()) -> None:
        self.masked = masked
        max_tokens = _sem_int("MAX_DECLARATION_TOKENS", _DEFAULT_MAX_DECLARATION_TOKENS)
        tokens: list[_Token] = []
        for match in _TOKEN.finditer(masked):
            if len(tokens) >= max_tokens:
                raise JavascriptReachabilityLimit(
                    "source binding JavaScript declaration token limit exceeded"
                )
            if not len(tokens) % 256:
                _active_pattern_timeout()
            tokens.append(_Token(match.group(), *match.span()))
        self.tokens = self._coalesce_identifiers(masked, tokens)
        self.starts = [token.start for token in self.tokens]
        self.pairs = self._pair_delimiters(self.tokens)
        self.lookahead = _LookaheadBudget(len(masked))
        self.declarations = sorted(declarations)
        self.declaration_starts = [start for start, _ in self.declarations]
        self.names: set[str] = set()

    def _coalesce_identifiers(self, masked: str, tokens: list[_Token]) -> list[_Token]:
        coalesced: list[_Token] = []
        first = 0
        while first < len(tokens):
            if not first % 256:
                _active_pattern_timeout()
            last = first + 1
            if self.identifier_part(tokens[first].value):
                while (
                    last < len(tokens)
                    and tokens[last - 1].end == tokens[last].start
                    and self.identifier_part(tokens[last].value)
                ):
                    last += 1
            start, end = tokens[first].start, tokens[last - 1].end
            coalesced.append(_Token(masked[start:end], start, end))
            first = last
        return coalesced

    @staticmethod
    def _pair_delimiters(tokens: list[_Token]) -> dict[int, int]:
        pairs: dict[int, int] = {}
        stack: list[int] = []
        for position, token in enumerate(tokens):
            if not position % 256:
                _active_pattern_timeout()
            if token.value in {"(", "[", "{"}:
                stack.append(position)
            elif token.value in {")", "]", "}"}:
                if stack and tokens[stack[-1]].value == {")": "(", "]": "[", "}": "{"}[token.value]:
                    pairs[stack.pop()] = position
                else:
                    stack.clear()
        return pairs

    @staticmethod
    def identifier_part(value: str) -> bool:
        return all(character in "$\u200c\u200d" or ("_" + character).isidentifier() for character in value)

    def record(self, position: int) -> None:
        offset = self.tokens[position].start
        prior = bisect_right(self.declaration_starts, offset) - 1
        if prior < 0 or offset >= self.declarations[prior][1]:
            self.names.add(self.value(position))

    def value(self, position: int) -> str:
        return self.tokens[position].value if position < len(self.tokens) else ""

    def name(self, position: int) -> str | None:
        value = self.value(position)
        normalized = value.replace("$", "_").replace("\u200c", "").replace("\u200d", "")
        return value if normalized.isidentifier() else None

    def type_arguments(self, position: int) -> int | None:
        end = _type_arguments_end(self.masked, self.tokens[position].start, self.lookahead)
        if end is None:
            return None
        after = bisect_left(self.starts, end)
        if self.value(after) not in {"(", ".", "[", ";", ",", ")", "]", "}", ""}:
            return None
        for cursor in range(position + 1, after):
            if self.value(cursor) == ";" or (self.value(cursor) == "=" and self.value(cursor + 1) != ">"):
                return None
            if cursor > position + 1:
                gap = self.masked[self.tokens[cursor - 1].end : self.tokens[cursor].start]
                if (
                    any(character in gap for character in "\n\r\u2028\u2029")
                    and self.name(cursor - 1) is not None
                    and self.name(cursor) is not None
                    and self.value(cursor - 1)
                    not in {"keyof", "typeof", "readonly", "infer", "extends", "const"}
                ):
                    return None
        return after

    def skip_expression(self, position: int) -> int:
        """Skip a pattern's default value, stopping at its containing separator."""
        start = position
        operators = {"=", "+", "-", "*", "/", "%", "&", "|", "^", "!", "?", ":", "<", ">"}
        while position < len(self.tokens):
            if not position % 256:
                _active_pattern_timeout()
            value = self.value(position)
            if value in {";", ")", "]", "}", ","}:
                break
            if value in {"const", "let", "var"} and self.value(position - 1) not in {"as", "<", "."}:
                break
            if position > start and self._asi_boundary(position, operators):
                break
            if value in {"(", "[", "{"}:
                if position not in self.pairs:
                    return len(self.tokens)
                position = self.pairs[position]
            elif value == "<":
                after = self.type_arguments(position)
                if after is not None:
                    position = after
                    continue
            position += 1
        return position

    def _asi_boundary(self, position: int, operators: set[str]) -> bool:
        previous = self.tokens[position - 1]
        value = self.value(position)
        gap = self.masked[previous.end : self.tokens[position].start]
        return (
            any(character in gap for character in "\n\r\u2028\u2029")
            and previous.value not in operators | {"in", "instanceof", "as", "satisfies", ",", "."}
            and value not in operators | {"in", "instanceof", "as", "satisfies", ".", "(", "["}
        )

    def _object_property_pattern(self, position: int, depth: int) -> int:
        key = position
        if self.value(position) == "[":
            if position not in self.pairs:
                raise ValueError("unbalanced JavaScript computed binding key")
            position = self.pairs[position] + 1
        elif self.value(position) != ":":
            position += 1
        if self.value(position) == ":":
            return self.pattern(position + 1, depth + 1)
        if self.name(key) is not None and position == key + 1:
            self.record(key)
            return position
        raise ValueError("unrecognized JavaScript binding property")

    def pattern(self, position: int, depth: int = 0) -> int:
        if depth >= MAX_JAVASCRIPT_NESTING:
            raise JavascriptReachabilityLimit("source binding JavaScript pattern nesting limit exceeded")
        _active_pattern_timeout()
        if self.name(position) is not None:
            self.record(position)
            return position + 1
        opening = self.value(position)
        if opening not in {"[", "{"} or position not in self.pairs:
            raise ValueError("unrecognized JavaScript binding pattern")
        ending = self.pairs[position]
        position += 1
        while position < ending:
            if self.value(position) == ",":
                if opening != "[":
                    raise ValueError("empty JavaScript object binding property")
                position += 1  # array holes
                continue
            rest = [self.value(position + offset) for offset in range(3)] == [".", ".", "."]
            if rest:
                position = self.pattern(position + 3, depth + 1)
            elif opening == "{":
                position = self._object_property_pattern(position, depth)
            else:
                position = self.pattern(position, depth + 1)
            if not rest and self.value(position) == "=":
                position = self.skip_expression(position + 1)
            if position > ending or self.value(position) not in {",", "]", "}"}:
                raise ValueError("unrecognized JavaScript binding separator")
            if rest and self.value(position) != self.value(ending):
                raise ValueError("JavaScript rest binding must be last")
            if self.value(position) == ",":
                position += 1
        return ending + 1


def _javascript_declaration_keyword(masked: str, start: int) -> bool:
    """Exclude member names, const assertions and leading const type parameters."""
    previous = start - 1
    while previous >= 0 and masked[previous].isspace():
        previous -= 1
    if previous >= 0 and masked[previous] in ".<,":
        return False
    end = previous + 1
    while previous >= 0 and (masked[previous].isalnum() or masked[previous] in "_$"):
        previous -= 1
    return masked[previous + 1 : end] != "as"


def _index_declaration_delimiters(
    masked: str, openings: list[tuple[int, bool]]
) -> tuple[dict[int, int], set[int]]:
    pairs: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    declaration_scopes: set[int] = set()
    owned: set[int] = set()
    pending = iter(openings)
    opening = next(pending, None)
    events = regex.finditer(
        r"(?<![\w$.])(?:const|let|var)\b|[()\[\]{};]",
        masked,
        timeout=_active_pattern_timeout(),
        concurrent=False,
    )
    for number, mark in enumerate(events):
        if not number % 256:
            _active_pattern_timeout()
        scope = stack[-1][1] if stack else -1
        while opening is not None and opening[0] <= mark.start():
            if scope in declaration_scopes:
                owned.add(opening[0])
            opening = next(pending, None)
        value = mark.group()
        if value in {"const", "let", "var"}:
            if _javascript_declaration_keyword(masked, mark.start()) and not regex.match(
                r"\s*[=:?!;(<}]", masked, pos=mark.end(), timeout=_active_pattern_timeout(), concurrent=False
            ):
                declaration_scopes.add(scope)
        elif value == ";":
            declaration_scopes.discard(scope)
        elif value in {"(", "[", "{"}:
            stack.append((value, mark.start()))
        elif stack and stack[-1][0] == {")": "(", "]": "[", "}": "{"}[value]:
            pairs[stack.pop()[1]] = mark.end()
            declaration_scopes.discard(scope)
        else:
            stack.clear()
            declaration_scopes.clear()
    return pairs, owned


def _javascript_declaration_names(
    masked: str, rest: str, declarations: list[tuple[int, int]], roots: Collection[str]
) -> set[str]:
    """Read balanced binding patterns without tokenizing their initializer bodies."""
    if not roots:
        return set()
    names = "|".join(re.escape(name) for name in roots)
    scalar = regex.compile(rf"(?<![\w$.])(?:const|let|var)\s+({names})(?![\w$])")
    declared = {
        match[1]
        for match in scalar.finditer(rest, timeout=_active_pattern_timeout(), concurrent=False)
        if _javascript_declaration_keyword(rest, match.start())
        and not regex.match(
            r"\s*[<>]", rest, pos=match.end(), timeout=_active_pattern_timeout(), concurrent=False
        )
    }
    uninitialized = regex.compile(
        rf"(?<![\w$.])(?:let|var)\s+[^;:{{}}()\[\]\r\n]*,\s*({names})(?![\w$])"
        r"(?=[ \t]*(?:;|\r?\n|$))"
    )
    declared.update(
        match[1]
        for match in uninitialized.finditer(rest, timeout=_active_pattern_timeout(), concurrent=False)
        if _javascript_declaration_keyword(rest, match.start())
    )
    candidates = list(
        regex.finditer(
            r"(?P<declaration>(?<![\w$.])(?:const|let|var)\s*)|(?P<comma>,\s*)",
            rest,
            timeout=_active_pattern_timeout(),
            concurrent=False,
        )
    )
    openings = [
        (match.end(), match.group("declaration") is not None)
        for match in candidates
        if rest[match.end() : match.end() + 1] in {"[", "{"}
        and (match.group("declaration") is None or _javascript_declaration_keyword(rest, match.start()))
    ]
    if not openings:
        return declared
    pairs, owned = _index_declaration_delimiters(masked, openings)
    ordered_declarations = sorted(declarations)
    declaration_starts = [start for start, _ in ordered_declarations]
    for start, direct in openings:
        end = pairs.get(start)
        if end is None:
            if direct:
                raise ValueError("unbalanced JavaScript binding pattern")
            continue
        if not direct and (
            start not in owned
            or not regex.match(
                r"\s*(?:=(?!=|>)|:)",
                masked,
                pos=end,
                timeout=_active_pattern_timeout(),
                concurrent=False,
            )
        ):
            continue
        first = max(0, bisect_right(declaration_starts, start) - 1)
        last = bisect_left(declaration_starts, end)
        exempt = [(a - start, b - start) for a, b in ordered_declarations[first:last] if b > start]
        reader = _JavascriptDeclarations(masked[start:end], exempt)
        reader.pattern(0)
        declared.update(reader.names)
    return declared


def _drop_uncertain_bindings(
    bindings: dict[str, _Binding],
    masked: str,
    declaration_spans: list[tuple[int, int]],
) -> None:
    """Forget each binding that is declared again, reassigned or shadowed outside its import declaration."""
    declaration_mask = list(masked)
    for start, end in declaration_spans:
        declaration_mask[start:end] = " " * (end - start)
    rest = "".join(declaration_mask)
    try:
        declared = _javascript_declaration_names(masked, rest, declaration_spans, bindings)
    except JavascriptReachabilityLimit as exc:
        raise _budget_exceeded(str(exc)) from exc
    except ValueError:
        bindings.clear()
        return
    for name in declared:
        bindings.pop(name, None)
    marks: tuple[list[int], list[int]] | None = None
    for name in list(bindings):
        escaped = re.escape(name)
        patterns = (
            rf"\b(?:class|function)\s+{escaped}\b",
            rf"(?<![\w$.]){escaped}\s*(?:=(?!=|>)|\+=|-=|\+\+|--)",
            rf"\bfunction\b[^(){{}};]*\([^)]*\b{escaped}\b[^)]*\)",
            rf"\([^()]*\b{escaped}\b[^()]*\)\s*(?::[^=;{{}}]+)?=>",
            rf"(?<![\w$.]){escaped}\s*=>",
            rf"(?<![\w$.]){escaped}\s*\.\s*[\w$]+\s*=(?!=)",
            rf"\bcatch\s*\(\s*{escaped}\b",
        )
        if any(
            regex.search(pattern, rest, timeout=_active_pattern_timeout(), concurrent=False)
            for pattern in patterns
        ):
            del bindings[name]
            continue
        if marks is None:
            marks = (
                [match.start() for match in re.finditer(r"\)", rest)],
                [match.start() for match in re.finditer(r"[{};]", rest)],
            )
        if _named_as_method_parameter(rest, escaped, *marks):
            del bindings[name]


def _named_as_method_parameter(rest: str, escaped: str, parentheses: list[int], terminals: list[int]) -> bool:
    """Whether a method declaration lists the name (``escaped``) among its parameters."""
    method = regex.compile(
        rf"(?:^|[;{{}}\n])\s*(?:async\s+)?[\w$]+\s*\([^)]*\b{escaped}\b[^)]*\)\s*(?::[^{{}};]+)?\{{"
    )
    seen: set[tuple[int, int]] = set()
    opens_body: dict[int, int] = {}
    for named in regex.finditer(rf"\b{escaped}\b", rest, timeout=_active_pattern_timeout(), concurrent=False):
        after = bisect_left(parentheses, named.end())
        if after == len(parentheses):
            return False
        close = parentheses[after]
        if close not in opens_body:
            opens_body[close] = _body_after_parameters(rest, close, terminals)
        terminal = opens_body[close]
        if terminal < 0:
            continue
        before = bisect_left(parentheses, named.start()) - 1
        window = (parentheses[before] + 1 if before >= 0 else 0, terminal + 1)
        if window in seen:
            continue
        seen.add(window)
        if method.search(rest, window[0], window[1], timeout=_active_pattern_timeout(), concurrent=False):
            return True
    return False


def _body_after_parameters(rest: str, close: int, terminals: list[int]) -> int:
    """The offset of the ``{`` that opens a body right after the ``)`` at ``close``, or -1."""
    size = len(rest)
    position = close + 1
    while position < size and rest[position].isspace():
        position += 1
    if position >= size:
        return -1
    if rest[position] == "{":
        return position
    if rest[position] != ":":
        return -1
    ending = bisect_left(terminals, position + 1)
    if ending < len(terminals) and rest[terminals[ending]] == "{" and terminals[ending] > position + 1:
        return terminals[ending]
    return -1


def _javascript_calls(text: str, masked: str, bindings: dict[str, _Binding]) -> list[_Call]:
    """Return the calls through ``bindings`` in code, each with its balanced argument text."""
    calls: list[_Call] = []
    tool_factories = tuple(
        name if binding.symbol == "tool" else f"{name}.tool"
        for name, binding in bindings.items()
        if binding.module == "ai" and binding.symbol in {"tool", ""}
    )
    if not bindings:
        return calls
    max_calls = _sem_int("MAX_BOUND_CALLS", _DEFAULT_MAX_BOUND_CALLS)
    max_call_text = _sem_int("MAX_CALL_TEXT", _DEFAULT_MAX_CALL_TEXT)
    roots = "|".join(re.escape(name) for name in sorted(bindings, key=len, reverse=True))
    rx = regex.compile(
        rf"(?<![\w$.])((?:{roots})(?:\s*\.\s*[A-Za-z_$][\w$]*)*)"
        rf"\s*(?:<[^;(){{}}]{{1,1000}}>)?\s*\("
    )
    line_at = line_counter(text)
    for match in rx.finditer(masked, timeout=_active_pattern_timeout(), concurrent=False):
        parts = re.split(r"\s*\.\s*", match.group(1))
        binding = bindings.get(parts[0])
        if binding is None:
            continue
        if len(calls) >= max_calls:
            raise _budget_exceeded("source binding call limit exceeded")
        opening = match.end() - 1
        limit = min(len(masked), opening + max_call_text)
        depth, end = 1, limit
        for parenthesis in _PARENTHESIS.finditer(masked, opening + 1, limit):
            depth += 1 if parenthesis.group() == "(" else -1
            if not depth:
                end = parenthesis.end()
                break
        symbol = ".".join(filter(None, (binding.symbol, *parts[1:])))
        calls.append(
            _Call(
                _Binding(binding.module, symbol, binding.constructed),
                text[opening:end],
                line_at(match.start()),
                masked[opening:end],
                tool_factories=tool_factories,
                start=match.start(),
                end=end,
                receiver=parts[0],
                partial=bool(depth),
            )
        )
    return calls
