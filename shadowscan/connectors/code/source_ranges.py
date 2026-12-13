"""Lexical ranges that cannot establish executable agent code.

Offsets refer to the original source. Signature patterns still see literal
arguments and module specifiers when they start at executable syntax (for
example ``from "@langchain/langgraph"``), but a match *starting* inside a
comment or a string cannot by itself establish framework use.
"""

from __future__ import annotations

import io
import re
import tokenize
import xml.etree.ElementTree as ET
from bisect import bisect_left

from shadowscan.connectors.code.source_lexer import _common_spans, _merged_spans, _other_source_ranges
from shadowscan.signatures.matcher import MatchTimeoutError, pattern_timeout
from shadowscan.utils.python_tokens import TokenizerFault, generate_tokens

_FSTRING_PREFIX = re.compile(r"^([rubf]{1,3})(\"\"\"|'''|\"|')", re.IGNORECASE)
_STRING_PREFIX = re.compile(r"(?i)[rubf]{0,3}(\"\"\"|'''|\"|')")
_MAX_FSTRING_DEPTH = 24

# A slash is a regular-expression delimiter only where an expression can start.
# In particular, after an identifier, literal, or closing expression delimiter
# it is division. This is deliberately a lexical approximation, not a JS parser.
_REGEX_PREFIX_WORDS = frozenset(
    {
        "await",
        "case",
        "delete",
        "do",
        "else",
        "in",
        "instanceof",
        "new",
        "of",
        "return",
        "throw",
        "typeof",
        "void",
        "yield",
    }
)
_CONTROL_HEADS = frozenset({"catch", "for", "if", "switch", "while", "with"})
# Keywords in a module, generator or async function but ordinary names in a script:
# without a parse, a `/` after one of them cannot be classified.
_AMBIGUOUS_REGEX_WORDS = frozenset({"await", "yield"})
# The regular-expression prefix words that no script can use as a name. Where JSX is only tried
# (``noncode_ranges``), an element is read after punctuation or one of these. After any other word
# (`yield`, `await`, or `of` after an operand) a "<" may be a comparison in a script, as it is after a
# keyword the walk cut out of a longer name at a zero-width joiner, a combining mark or an escape
# (`a\u200ctypeof <a> 1`).
_ELEMENT_PREFIX_WORDS = _REGEX_PREFIX_WORDS - {"await", "of", "yield"}
_MAX_REGEX_LENGTH = 8192
# Extensions whose source is TypeScript (a postfix "!" asserts non-null), and plain JavaScript extensions
# in which React code keeps JSX anyway.
_TYPESCRIPT_DIALECTS = frozenset({".ts", ".tsx", ".mts", ".cts"})
_JSX_RETRY_DIALECTS = frozenset({".js", ".mjs", ".cjs"})
# Text a JSX reading can change: a closing or self-closing tag. A plain .js file without one is never
# read twice.
_JSX_TAG_HINT = re.compile(r"</[A-Za-z]|/>")
# Qt Linguist translations (<TS>) and Tiled tilesets (<tileset>) are XML documents named .ts or .tsx. Such
# a document must open with an XML declaration or a document type declaration, which no TypeScript or
# TSX source can start with (`<TS>expr` is a type assertion, `<TS></TS>;` a JSX statement), and a file
# that also has module syntax is not treated as one (see ``_xml_data_document``).
_XML_DOCUMENT = re.compile(
    r"\ufeff?\s*(?:<\?xml[^>]*\?>\s*(?:<!DOCTYPE\s+(?:TS|tileset)[^>]*>\s*)?|<!DOCTYPE\s+(?:TS|tileset)[^>]*>\s*)"
    r"<(?:TS|tileset)[\s>]"
)
_XML_DATA_ROOTS = ("TS", "tileset")
_MODULE_SYNTAX = re.compile(r"^[ \t]*(?:import|export)\b|\brequire\s*\(", re.MULTILINE)
# Real regular expression literals can be long: generated Unicode tables such as emoji-regex's run to
# tens of kilobytes on one line. The scan is linear, never leaves its line and is not repeated once it
# fails (the rest of the line is skipped), so this bound only decides when a literal that has not
# closed is too long to trust.
_MAX_REGEX_LITERAL_LENGTH = 262_144
# ECMAScript line terminators: LF, CR, LINE SEPARATOR and PARAGRAPH SEPARATOR (CRLF counts once).
_JS_LINE_TERMINATORS = "\n\r\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}"
_JS_LINE_BREAK = re.compile(f"[{_JS_LINE_TERMINATORS}]")
_JS_REGEX_SPECIAL = re.compile(f"[\\\\\\[\\]/{_JS_LINE_TERMINATORS}]")
# What can open a string, a template or a comment when the body of a regular expression is read as code.
_REGEX_BODY_OPENER = re.compile("[\"'`/]")
_NON_SPACE = re.compile(r"\S")


def _js_line_end(text: str, pos: int) -> int:
    """Return the offset of the first line terminator at or after ``pos``, or the end of ``text``."""
    match = _JS_LINE_BREAK.search(text, pos)
    return len(text) if match is None else match.start()


def _skip_trivia(text: str, pos: int) -> int:
    """Return the first offset at or after ``pos`` that is neither whitespace nor inside a comment.

    This only looks ahead. An unterminated block comment returns -1: the lexer
    reports it when its own walk reaches the comment.
    """
    size = len(text)
    while pos < size:
        if text[pos].isspace():
            pos += 1
        elif text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end < 0:
                return -1
            pos = end + 2
        elif text.startswith("//", pos):
            pos = _js_line_end(text, pos + 2)
        else:
            break
    return pos


def _property_name_start(text: str, pos: int) -> int:
    """Return the offset of the name after a property-access dot that ends at ``pos``, or -1."""
    if pos < len(text) and (text[pos].isalpha() or text[pos] in "_$"):
        return pos
    pos = _skip_trivia(text, pos)
    if pos >= 0 and text.startswith("#", pos):  # private name: `this.#of`
        pos += 1
    if 0 <= pos < len(text) and (text[pos].isalpha() or text[pos] in "_$"):
        return pos
    return -1


def _skip_js_regex_flags(text: str, pos: int) -> int:
    size = len(text)
    while pos < size and (text[pos].isalnum() or text[pos] in "_$"):
        pos += 1
    return pos


def _javascript_regex_end(text: str, start: int, budget: _LookaheadBudget | None = None) -> int | None:
    """Find the end of a regex literal, honoring escapes and character classes.

    A missing delimiter or an oversized literal is ambiguous; the caller masks
    the remainder of that line and reports incomplete lexical analysis. A caller
    that tries a candidate it will not consume passes ``budget``, which is charged
    the length scanned, so that thousands of candidates cannot each rescan a line.
    """
    pos = start + 1
    in_class = False
    end = None
    limit = min(len(text), start + _MAX_REGEX_LITERAL_LENGTH)
    while pos < limit:
        hit = _JS_REGEX_SPECIAL.search(text, pos, limit)
        if hit is None:
            pos = limit
            break
        pos = hit.start()
        char = text[pos]
        if char in _JS_LINE_TERMINATORS:
            break
        if char == "\\":
            if pos + 1 >= limit or text[pos + 1] in _JS_LINE_TERMINATORS:
                break
            pos += 2
            continue
        if char == "[" and not in_class:
            in_class = True
        elif char == "]" and in_class:
            in_class = False
        elif char == "/" and not in_class:
            pos = _skip_js_regex_flags(text, pos + 1)
            end = pos
            break
        pos += 1
    if budget is not None:
        budget.spend(pos - start)
    return end


_MAX_TYPE_ARGUMENTS_LENGTH = 1024
# Deciding whether a "<" opens a JSX element looks ahead over a bounded window. Each look-ahead is
# cheap, but a file of thousands of "<A>(" would repeat a window of thousands of characters for every
# one of them. The look-ahead of one walk is therefore charged to an allowance made of a fixed floor
# plus a multiple of the input length: far more than real components spend (a small fraction of a
# character per character), and little enough that hostile input ends within a second or so.
_LOOKAHEAD_FLOOR = 65_536
_LOOKAHEAD_PER_CHARACTER = 4


class _LookaheadBudget:
    """The look-ahead allowance of one lexical walk; exhausting it raises ``MatchTimeoutError``.

    The connector reports that as an incomplete scan of the file, like the other bounded analyses.
    The per-file time budget is checked at the same points.
    """

    __slots__ = ("remaining",)

    def __init__(self, size: int) -> None:
        self.remaining = _LOOKAHEAD_FLOOR + _LOOKAHEAD_PER_CHARACTER * size

    def spend(self, count: int) -> None:
        self.remaining -= count
        if self.remaining < 0:
            raise MatchTimeoutError("JavaScript lexical analysis look-ahead budget exceeded")
        pattern_timeout()


def _type_arguments_end(text: str, start: int, budget: _LookaheadBudget) -> int | None:
    """Return the offset after a balanced TypeScript type-argument list at ``text[start] == "<"``.

    Handles nested lists, quoted literal types and `=>` in function types.
    Anything unbalanced within the bound is not a type-argument list.
    """
    depth = 0
    pos = start
    limit = min(len(text), start + _MAX_TYPE_ARGUMENTS_LENGTH)
    end = None
    while pos < limit:
        char = text[pos]
        if char in "\"'`":
            closing = text.find(char, pos + 1, limit)
            if closing < 0:
                pos = limit
                break
            pos = closing + 1
            continue
        if char == "<":
            depth += 1
        elif char == ">" and text[pos - 1] != "=":
            depth -= 1
            if depth == 0:
                end = pos + 1
                break
        pos += 1
    budget.spend(pos - start)
    return end


def _parenthesized_end(text: str, start: int, budget: _LookaheadBudget) -> int | None:
    """Return the offset after the balanced parenthesized group at ``text[start] == "("``."""
    depth = 0
    pos = start
    limit = min(len(text), start + _MAX_REGEX_LENGTH)
    end = None
    while pos < limit:
        char = text[pos]
        if char in "\"'`":
            closing = text.find(char, pos + 1, limit)
            if closing < 0:
                pos = limit
                break
            pos = closing + 1
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                end = pos + 1
                break
        pos += 1
    budget.spend(pos - start)
    return end


def _jsx_open_tag(text: str, start: int, budget: _LookaheadBudget) -> tuple[str, int] | None:
    """Return the JSX tag name and the offset where its attributes begin.

    TSX allows explicit type arguments on an element (`<Select<Option> ...>`,
    `<Form<{ email: string }>>`); they are skipped so that the type argument
    is not mistaken for a nested opening tag.
    """
    if text.startswith("<>", start):
        return "", start + 1
    pos = start + 1
    if pos >= len(text) or not (text[pos].isascii() and text[pos].isalpha()):
        return None
    pos += 1
    while pos < min(len(text), start + 129) and (
        (text[pos].isascii() and text[pos].isalnum()) or text[pos] in "_.$:-"
    ):
        pos += 1
    name = text[start + 1 : pos]
    if pos < len(text) and text[pos] == "<":
        after = _type_arguments_end(text, pos, budget)
        if after is None or after == len(text) or text[after] not in " \t\r\n/>":
            return None
        return name, after
    if pos == len(text) or text[pos] not in " \t\r\n/>":
        return None
    # A bare `<T>(...) => ...` in TSX is a generic arrow function, with no
    # JSX closing tag. Leave its body visible to the scanner. Element text
    # that merely starts with a parenthesis (`<Text>({n})</Text>`) is JSX.
    if name[0].isupper():
        if text.startswith(">(", pos):
            group_end = _parenthesized_end(text, pos + 1, budget)
            if group_end is None or text[group_end : group_end + 64].lstrip().startswith(("=>", ":")):
                return None
        # Constrained and defaulted TSX generic arrows can look like JSX
        # opening tags: `<T extends object>(x: T) => x` and `<T = X>(...)`.
        suffix = text[pos : min(len(text), pos + 64)].lstrip()
        constraint = suffix.startswith("extends") and (
            len(suffix) == 7 or suffix[7].isspace() or suffix[7] in "<{"
        )
        if constraint or suffix.startswith("="):
            end = text.find(">(", pos, min(len(text), pos + 1024))
            if end >= 0 and "=>" in text[end + 2 : min(len(text), end + 258)]:
                return None
    return name, pos


def noncode_ranges(
    text: str,
    language: str | None,
    dialect: str | None = None,
    *,
    jsx: bool = False,
) -> tuple[list[tuple[int, int]], bool]:
    """Return sorted ignored half-open spans and whether lexing was incomplete.

    ``jsx`` is ignored for .js, .mjs and .cjs files, which never declare JSX: it is tried there only as
    described below.
    """
    if language == "python":
        return _python_ranges(text)
    if language == "javascript":
        typescript = dialect in _TYPESCRIPT_DIALECTS
        if typescript and _xml_data_document(text):
            return [(0, len(text))], False  # a Qt Linguist translation: data that happens to be named .ts
        if dialect in _JSX_RETRY_DIALECTS:
            jsx = False
        spans, incomplete = _javascript_ranges(text, jsx=jsx, typescript=typescript)
        if dialect in _JSX_RETRY_DIALECTS and (incomplete or _JSX_TAG_HINT.search(text)):
            # React projects keep JSX in .js files. Read as plain JavaScript, a JSX closing tag is a
            # division followed by an unterminated regular expression, and element text such as
            # `src/*.js` opens a comment that can run to a later `*/` and hide code while the walk
            # still completes. Read as JSX, valid script code can look like an element: `yield <a> 1`
            # compares (``_ELEMENT_PREFIX_WORDS`` makes that reading ambiguous), and the second "<" of
            # a left shift never opens one. When only one reading completes it is used; when both do,
            # only what both mask stays masked, so code either reading shows stays visible.
            try:
                retried, retried_incomplete = _javascript_ranges(
                    text, jsx=True, typescript=typescript, implicit_jsx=True
                )
            except MatchTimeoutError:
                if incomplete:
                    raise
                # The plain reading completed, but the file holds tag-shaped text whose JSX reading
                # could not be checked: it might hide code, so coverage is incomplete.
                return spans, True
            if incomplete:
                return (retried, False) if not retried_incomplete else (spans, True)
            if not retried_incomplete:
                return _common_spans(spans, retried), False
        return spans, incomplete
    if language in {"go", "rust", "java", "dotnet", "ruby", "php", "swift", "dart"}:
        return _other_source_ranges(text, language, dialect)
    return [], False


def nul_reading_ranges(
    text: str,
    spans: list[tuple[int, int]],
    language: str | None,
    dialect: str | None = None,
    *,
    jsx: bool = False,
) -> tuple[list[tuple[int, int]], bool]:
    """Lex ``text``, a source with NUL bytes, and combine it with ``spans``, its ignored spans without them.

    Bash drops NUL bytes, but Node and PHP keep them, and removing one can join two characters into a
    token: the regular expression `/<NUL>*/` becomes a comment opener that masks the code after it, and
    `?<NUL>>` in a PHP comment a closing tag. Either reading may be the one that runs, so only what both
    mask is returned, in offsets of the text without the NUL bytes, and the lexing is incomplete unless
    both readings are complete and mask the same text.
    """
    kept, incomplete = noncode_ranges(text, language, dialect, jsx=jsx)
    nuls = [match.start() for match in re.finditer("\x00", text)]
    # An offset less the NUL bytes before it is the same place in the text without them.
    moved = _merged_spans(
        [(start - bisect_left(nuls, start), end - bisect_left(nuls, end)) for start, end in kept]
    )
    moved = [span for span in moved if span[0] < span[1]]
    spans = [span for span in _merged_spans(spans) if span[0] < span[1]]
    return _common_spans(moved, spans), incomplete or moved != spans


def _xml_data_document(text: str) -> bool:
    """Whether a .ts or .tsx file is a Qt Linguist translation or a Tiled tileset, not TypeScript.

    It must open as ``_XML_DOCUMENT`` describes, have no module syntax, end with the closing tag of its
    root, and be well-formed XML with that root. As in semantic_config.py, a document that declares
    entities or attribute defaults is not parsed (ElementTree expands them in memory).
    """
    if not _XML_DOCUMENT.match(text) or _MODULE_SYNTAX.search(text):
        return False
    if not text.rstrip().endswith(tuple(f"</{root}>" for root in _XML_DATA_ROOTS)):
        return False
    upper = text.upper()
    if "<!ENTITY" in upper or "<!ATTLIST" in upper:
        return False
    try:
        root = ET.fromstring(text.removeprefix("\ufeff"))  # noqa: S314 - entity declarations are refused before parsing; see the guard above
    except (ET.ParseError, RecursionError, ValueError):
        return False
    return root.tag in _XML_DATA_ROOTS


def _python_ranges(text: str) -> tuple[list[tuple[int, int]], bool]:
    # Python's file reader treats a standalone CR as a newline, whereas
    # StringIO.readline does not. Normalize only those CRs, preserving every
    # offset so ignored spans still refer to the original source.
    lex_text = re.sub(r"\r(?!\n)", "\n", text) if "\r" in text else text
    # tokenize.readline advances at '\n' only. str.splitlines() also treats
    # Unicode separators inside a quoted value as line breaks and would shift
    # later ignored spans away from their original source positions.
    offsets = [0, *(match.end() for match in re.finditer("\n", lex_text))]
    if offsets[-1] != len(lex_text):
        offsets.append(len(lex_text))

    spans: list[tuple[int, int]] = []
    ambiguous = False
    resume_line: int | None = 0  # zero-based line at which the tokenizer (re)starts
    reader = io.StringIO(lex_text)
    while resume_line is not None:
        reader.seek(offsets[min(resume_line, len(offsets) - 1)])
        ambiguous, resume_line = _python_ranges_from(lex_text, offsets, resume_line, spans, reader)
    return sorted(spans), ambiguous


_UNTERMINATED_ONE_LINE_STRING = "unterminated string literal"


def _python_ranges_from(
    text: str,
    offsets: list[int],
    first_line: int,
    spans: list[tuple[int, int]],
    reader: io.StringIO,
) -> tuple[bool, int | None]:
    """Tokenize from ``first_line``; return (ambiguous, line to resume at or None)."""

    def offset(position: tuple[int, int]) -> int:
        line, column = position
        line += first_line
        return min(len(text), offsets[min(line - 1, len(offsets) - 1)] + column)

    fstring_starts: list[int] = []
    fstring_start_type = getattr(tokenize, "FSTRING_START", None)
    fstring_end_type = getattr(tokenize, "FSTRING_END", None)
    fstring_parts = {
        getattr(tokenize, name)
        for name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END")
        if hasattr(tokenize, name)
    }
    read_to = (1, 0)  # where the last token the tokenizer produced ended
    try:
        for count, token in enumerate(generate_tokens(reader.readline)):
            read_to = token.end
            # The C tokenizer runs without a Python check point, and on CPython 3.12.0 to
            # 3.12.3 it is quadratic in the tokens of one long logical line. Charge the
            # per-input matching budget between tokens, as the JavaScript lexer does, so a
            # hostile single-line file fails closed instead of burning a core (the deadline
            # watchdog cannot interrupt a thread holding the GIL in C).
            if count % 1024 == 0:
                pattern_timeout()
            if token.type == tokenize.STRING:
                prefix = _FSTRING_PREFIX.match(token.string)
                if prefix is not None and "f" in prefix.group(1).lower():
                    inner, incomplete = _legacy_fstring_ranges(token.string, offset(token.start))
                    if incomplete:
                        spans.append((offset(token.start), offset(token.end)))
                        return True, None
                    spans.extend(inner)
                else:
                    spans.append((offset(token.start), offset(token.end)))
            elif token.type == tokenize.COMMENT or token.type in fstring_parts:
                spans.append((offset(token.start), offset(token.end)))
                if token.type == fstring_start_type:
                    fstring_starts.append(offset(token.start))
                elif token.type == fstring_end_type and fstring_starts:
                    fstring_starts.pop()
            elif token.type == tokenize.ERRORTOKEN and token.string in {'"', "'"}:
                # Unclosed one-line literal (Python 3.11): do not scan its prose
                # as code; the tokenizer itself continues on the next line.
                start = offset(token.start)
                end = text.find("\n", start)
                spans.append((start, len(text) if end < 0 else end))
    except (tokenize.TokenError, IndentationError) as exc:
        if fstring_starts:
            start = fstring_starts[0]
            spans[:] = [*(span for span in spans if span[1] <= start), (start, len(text))]
            return True, None
        message = str(exc.args[0]) if exc.args else ""
        position = exc.args[1] if isinstance(exc, tokenize.TokenError) else (exc.lineno or 1, exc.offset or 0)
        if isinstance(exc, tokenize.TokenError) and message.startswith(_UNTERMINATED_ONE_LINE_STRING):
            # Python 3.12+ aborts on an unclosed one-line literal where 3.11
            # emitted an ERRORTOKEN and carried on. Mask that line (the
            # reported column is one past the opening quote) and resume on the
            # next line so the remainder keeps the same coverage as 3.11.
            start = max(offset((position[0], 0)), offset(position) - 1)
            end = text.find("\n", start)
            if end < 0:
                spans.append((start, len(text)))
                return False, None
            spans.append((start, end))
            return False, first_line + position[0]
        if isinstance(exc, tokenize.TokenError) and "multi-line statement" in message:
            # An unclosed bracket: every token through EOF has been read, and its
            # literals masked, so nothing is left to mask. Python 3.11 reports
            # this error past the last line; 3.12+ reports the start of the last
            # line, which would mask code the tokenizer already read.
            return False, None
        _mask_rest(spans, text, offset(position))  # an error reported at EOF itself masks nothing
        # An unterminated multi-line literal is masked through EOF: nothing after
        # its opening can be executable Python. Any other tokenizer error
        # (Python 3.12+ raises for mid-file lexical errors that 3.11 tolerated)
        # masks the remainder ambiguously and must mark the file incomplete.
        return not (isinstance(exc, tokenize.TokenError) and "EOF" in message), None
    except (TokenizerFault, UnicodeError):
        # The interpreter failed, not the text: CPython 3.12's tokenizer does for a NUL byte after an
        # indented line (found by the fuzzing in #259; see shadowscan.utils.python_tokens),
        # where 3.13 raises TokenError. Its UnicodeError, which python_tokens passes through as a
        # documented error, is the same failure here: the text is already decoded, yet 3.12 raises
        # UnicodeDecodeError for a multi-byte character before a backslash line break inside an
        # f-string's replacement field, where 3.11 and 3.13 raise TokenError (lexing fuzz target,
        # 2026-11-15). Uncaught, it dropped the whole file as incomplete, its real usage included.
        # Nothing past the last token read can be said to be code, so it is masked and the file
        # reported incomplete, as for any other tokenizer error.
        _mask_rest(spans, text, offset(read_to))
        return True, None
    if fstring_starts:
        start = fstring_starts[0]
        spans[:] = [*(span for span in spans if span[1] <= start), (start, len(text))]
        return True, None
    return False, None


def _mask_rest(spans: list[tuple[int, int]], text: str, start: int) -> None:
    """Mask ``text`` from ``start`` to its end; a ``start`` at the end masks nothing."""
    if start < len(text):
        spans.append((start, len(text)))


def _legacy_fstring_ranges(token: str, base: int, depth: int = 0) -> tuple[list[tuple[int, int]], bool]:
    """Find executable replacements in a Python 3.11 f-string STRING token."""
    if depth > _MAX_FSTRING_DEPTH:
        return [(base, base + len(token))], True
    match = _FSTRING_PREFIX.match(token)
    if match is None or "f" not in match.group(1).lower():
        return [(base, base + len(token))], False
    quote = match.group(2)
    body_start, body_end = match.end(), len(token) - len(quote)
    if body_end < body_start or not token.endswith(quote):
        return [(base, base + len(token))], True
    return _LegacyFStringWalker(token, base, body_start, body_end).walk(depth)


class _LegacyFStringWalker:
    """Bounded scanner for Python 3.11 single-token f-strings."""

    __slots__ = ("base", "body_end", "body_start", "spans", "token")

    def __init__(self, token: str, base: int, body_start: int, body_end: int) -> None:
        self.token = token
        self.base = base
        self.body_start = body_start
        self.body_end = body_end
        self.spans: list[tuple[int, int]] = [(base, base + body_start)]

    def walk(self, depth: int) -> tuple[list[tuple[int, int]], bool]:
        if self._literal(self.body_start, depth, terminates=False) is None:
            return [(self.base, self.base + len(self.token))], True
        self._mask(self.body_end, len(self.token))
        return sorted(self.spans), False

    def _mask(self, start: int, end: int) -> None:
        if end > start:
            self.spans.append((self.base + start, self.base + end))

    def _quoted(self, start: int) -> tuple[int, bool, bool] | None:
        token = self.token
        prefix = _STRING_PREFIX.match(token, start)
        if prefix is None or (
            start > self.body_start and (token[start - 1].isalnum() or token[start - 1] == "_")
        ):
            return None
        delimiter = prefix.group(1)
        i = prefix.end()
        while i < self.body_end:
            if token[i] == "\\":
                i += 2
            elif token.startswith(delimiter, i):
                return i + len(delimiter), "f" in token[start : prefix.start(1)].lower(), True
            else:
                i += 1
        return self.body_end, False, False

    def _consume_quoted_in_expr(self, i: int, depth: int) -> tuple[bool, int | None]:
        string = self._quoted(i)
        if string is None:
            return False, i
        stop, nested_f, closed = string
        if not closed:
            return True, None
        if nested_f:
            nested, incomplete = _legacy_fstring_ranges(self.token[i:stop], self.base + i, depth + 1)
            if incomplete:
                return True, None
            self.spans.extend(nested)
        else:
            self._mask(i, stop)
        return True, stop

    def _expression(self, start: int, depth: int) -> int | None:
        if depth > _MAX_FSTRING_DEPTH:
            return None
        token, body_end = self.token, self.body_end
        brackets: list[str] = []
        i = start
        while i < body_end:
            matched_quote, next_i = self._consume_quoted_in_expr(i, depth)
            if matched_quote:
                if next_i is None:
                    return None
                i = next_i
                continue
            char = token[i]
            if char in "([{":
                brackets.append({"(": ")", "[": "]", "{": "}"}[char])
            elif char in ")]}":
                if brackets and char == brackets[-1]:
                    brackets.pop()
                elif char == "}" and not brackets:
                    return i + 1
                else:
                    return None
            elif not brackets and char == ":":
                return self._literal(i, depth + 1, terminates=True)
            elif not brackets and char == "!" and i + 1 < body_end and token[i + 1] != "=":
                if token[i + 1] not in "rsa":
                    return None
                self._mask(i, i + 2)
                i += 1
            i += 1
        return None

    def _literal(self, start: int, depth: int, *, terminates: bool) -> int | None:
        if depth > _MAX_FSTRING_DEPTH:
            return None
        token, body_end = self.token, self.body_end
        i = start
        segment = start
        while i < body_end:
            if token[i] == "\\":
                i += 1 if i + 1 < body_end and token[i + 1] in "{}" else 2
            elif token.startswith("{{", i) or token.startswith("}}", i):
                i += 2
            elif token[i] == "{":
                self._mask(segment, i + 1)
                replacement_end = self._expression(i + 1, depth + 1)
                if replacement_end is None:
                    return None
                i = replacement_end
                segment = i
            elif token[i] == "}":
                if not terminates:
                    return None
                self._mask(segment, i + 1)
                return i + 1
            else:
                i += 1
        self._mask(segment, body_end)
        return None if terminates else body_end


def _follows_operand_on_same_line(text: str, pos: int) -> bool:
    """Whether the token before ``text[pos]`` on its line ends with a name, ")" or "]".

    A TypeScript non-null assertion follows such an operand. After "}" the walk cannot tell a block
    from an object literal, so `} !/'/.test(s)` stays what it was: a regular expression is possible,
    and the ambiguity checks that already guard a slash after "}" decide.
    """
    before = pos - 1
    while before >= 0 and text[before] in " \t":
        before -= 1
    return before >= 0 and (text[before].isalnum() or text[before] in "_$)]")


def _javascript_ranges(
    text: str, *, jsx: bool = False, typescript: bool = False, implicit_jsx: bool = False
) -> tuple[list[tuple[int, int]], bool]:
    return _JavaScriptLexer(text, jsx, typescript, implicit_jsx).run()


class _JavaScriptLexer:
    """One lexical walk over JavaScript or TypeScript source for ``_javascript_ranges``.

    ``run`` dispatches on the innermost mode; each mode method consumes input
    until the mode stack changes and returns the next index. A construct left
    open at the end of the input masks the remainder and marks the walk
    incomplete.
    """

    __slots__ = (
        "budget",
        "can_start_regex",
        "control_parens",
        "control_pending",
        "implicit_jsx",
        "incomplete",
        "jsx",
        "modes",
        "open_jsx_tags",
        "pending_jsx_tags",
        "size",
        "spans",
        "text",
        "typescript",
    )

    def __init__(self, text: str, jsx: bool, typescript: bool = False, implicit_jsx: bool = False) -> None:
        self.text = text
        self.size = len(text)
        self.jsx = jsx
        self.typescript = typescript
        # JSX tried in a file that does not declare it (``noncode_ranges``), which may be a script.
        self.implicit_jsx = implicit_jsx
        self.budget = _LookaheadBudget(self.size)
        self.spans: list[tuple[int, int]] = []
        # Template text is inert; ${...} expressions are scanned as executable code.
        # The stack also allows nested template literals in interpolation bodies.
        # JSX modes carry the offset where their inert text began.
        self.modes: list[tuple[str, int]] = [("code", 0)]
        self.pending_jsx_tags: list[str] = []
        self.open_jsx_tags: list[str] = []
        # One lexical expression context for each active code/interpolation body.
        # Template text has no expression context of its own.
        self.can_start_regex = [True]
        self.control_pending = [False]
        self.control_parens: list[list[bool]] = [[]]
        self.incomplete = False

    def run(self) -> tuple[list[tuple[int, int]], bool]:
        modes = self.modes
        i = 1 if self.text.startswith("\ufeff") else 0
        if self.text.startswith("#!", i):
            end = _js_line_end(self.text, i + 2)
            self.spans.append((i, end))
            i = end
        while i < self.size:
            mode, depth = modes[-1]
            if mode == "template":
                i = self._template(i)
            elif mode == "jsx_text":
                i = self._jsx_text(i, depth)
            elif mode == "jsx_tag":
                i = self._jsx_tag(i, depth)
            else:
                i = self._code(i, mode, depth)
        return self.spans, self.incomplete or len(modes) != 1

    def _unterminated(self, start: int) -> int:
        """Mask from ``start`` to the end of an input whose construct never closes."""
        self.spans.append((start, self.size))
        self.incomplete = True
        return self.size

    def _enter_expression(self, mode: str) -> None:
        self.modes.append((mode, 1))
        self.can_start_regex.append(True)
        self.control_pending.append(False)
        self.control_parens.append([])

    def _leave_expression(self, i: int, mode: str) -> None:
        """Close the interpolation or JSX expression whose final ``}`` is at ``i``."""
        self.spans.append((i, i + 1))
        self.modes.pop()
        self.can_start_regex.pop()
        self.control_pending.pop()
        self.control_parens.pop()
        if mode == "jsx_expression":
            self.modes[-1] = (self.modes[-1][0], i + 1)

    def _flag_slash_after_brace(self, i: int) -> None:
        """Mark the walk incomplete when the slash after the ``}`` at ``i`` could hide code.

        After a block a slash starts a regular expression and after an object literal it divides.
        Without a parse the two cannot be told apart, and this walk reads a division. That is harmless
        unless the text up to the next slash is a valid regular expression holding a quote, a backtick
        or a slash: read as code, `}` newline `/'/.test(x); code()` opens a "string" that masks the
        rest of the line, and `[//]` opens a comment. Anything else reads the same either way, or is
        exposed rather than hidden, so JSX text such as `{a}/{b}` in a `.js` file is not flagged.
        """
        text = self.text
        following = _NON_SPACE.search(text, i + 1)
        if following is None or following.group() != "/":
            return  # the usual case; only a slash can start a comment or a regular expression
        slash = _skip_trivia(text, following.start())
        if 0 <= slash < self.size and text[slash] == "/":
            end = _javascript_regex_end(text, slash, self.budget)
            if end is not None and _REGEX_BODY_OPENER.search(
                text, slash + 1, text.rfind("/", slash + 1, end)
            ):
                self.incomplete = True

    def _template(self, i: int) -> int:
        """Mask template text from ``i`` through the next ``${`` or the closing backtick."""
        text, size = self.text, self.size
        start = i
        while i < size:
            if text[i] == "\\":
                i += 2
            elif text.startswith("${", i):
                self.spans.append((start, i + 2))
                self._enter_expression("interpolation")
                return i + 2
            elif text[i] == "`":
                self.spans.append((start, i + 1))
                self.modes.pop()
                return i + 1
            else:
                i += 1
        return self._unterminated(start)

    def _jsx_text(self, i: int, start: int) -> int:
        """Walk JSX text that began at ``start`` to a closing tag, an expression or a child tag."""
        text, size, spans, modes = self.text, self.size, self.spans, self.modes
        while i < size:
            if text.startswith("</", i):
                end = text.find(">", i + 2, min(size, i + _MAX_REGEX_LENGTH))
                if end < 0:
                    return self._unterminated(start)
                spans.append((start, i))
                spans.append((i, end + 1))
                if not self.open_jsx_tags or text[i + 2 : end].strip() != self.open_jsx_tags.pop():
                    self.incomplete = True
                modes.pop()
                i = end + 1
                if modes[-1][0] in {"jsx_tag", "jsx_text"}:
                    modes[-1] = (modes[-1][0], i)
                return i
            if text[i] == "{":
                spans.append((start, i + 1))
                self._enter_expression("jsx_expression")
                return i + 1
            opened = _jsx_open_tag(text, i, self.budget) if text[i] == "<" else None
            if opened is not None:
                spans.append((start, i))
                modes.append(("jsx_tag", i))
                self.pending_jsx_tags.append(opened[0])
                return opened[1]
            i += 1
            if i == size:
                return self._unterminated(start)
        return i

    def _jsx_tag(self, i: int, start: int) -> int:
        """Walk a JSX tag that began at ``start`` to an attribute expression or its closing ``>``."""
        text, size, spans, modes = self.text, self.size, self.spans, self.modes
        # Whether the last significant character was ``/``. Each walk starts
        # after the tag name, its type arguments or an attribute expression's
        # ``}``, none of which ends in ``/``. Comments do not count, so
        # ``<div /* note */>`` is not self-closing.
        slash = False
        # Whether the last significant character was ``=``: an ``<`` there is a
        # brace-less JSX attribute value (``title=<span>…</span>``), which is
        # legal JSX; anywhere else ``<`` inside a tag keeps the generic walk.
        equals = False
        while i < size:
            # Comments may separate attributes; their text is never an
            # attribute string or expression.
            if text.startswith("//", i):
                end = _js_line_end(text, i + 2)
                if end >= size:
                    return self._unterminated(start)
                i = end
                continue
            if text.startswith("/*", i):
                end = text.find("*/", i + 2)
                if end < 0:
                    return self._unterminated(start)
                i = end + 2
                continue
            if text[i] in {'"', "'"}:
                # A JSX attribute string has no escapes: `title="\"` is complete, and it may span lines.
                end = text.find(text[i], i + 1)
                if end < 0:
                    return self._unterminated(start)
                i = end + 1
                slash = False
                equals = False
                continue
            if text[i] == "{":
                spans.append((start, i + 1))
                self._enter_expression("jsx_expression")
                return i + 1
            if text[i] == "<" and equals:
                # Brace-less JSX element as an attribute value. Only a span that
                # _jsx_open_tag accepts starts a child element; a stray ``<``
                # falls through to the generic walk and still fails closed.
                opened = _jsx_open_tag(text, i, self.budget)
                if opened is not None:
                    spans.append((start, i))
                    modes.append(("jsx_tag", i))
                    self.pending_jsx_tags.append(opened[0])
                    return opened[1]
            if text[i] == ">":
                spans.append((start, i + 1))
                name = self.pending_jsx_tags.pop()
                self_closing = slash
                i += 1
                modes.pop()
                if self_closing:
                    if modes[-1][0] in {"jsx_tag", "jsx_text"}:
                        modes[-1] = (modes[-1][0], i)
                else:
                    self.open_jsx_tags.append(name)
                    modes.append(("jsx_text", i))
                return i
            if not text[i].isspace():
                slash = text[i] == "/"
                equals = text[i] == "="
            i += 1
            if i == size:
                return self._unterminated(start)
        return i

    def _string(self, start: int) -> int:
        """Mask a quoted string; an unclosed one ends at its line break."""
        text, size = self.text, self.size
        quote = text[start]
        i = start + 1
        while i < size and text[i] != quote and text[i] not in "\r\n":
            if text[i] == "\\":
                # A backslash continues the string over a line break; CRLF is one break.
                i += 3 if text.startswith("\r\n", i + 1) else 2
            else:
                i += 1
        # A backslash that ends the text steps over its end, and a span may not run past it.
        i = min(i, size)
        if i < size and text[i] == quote:
            i += 1
        self.spans.append((start, i))
        return i

    def _regex(self, start: int) -> int:
        """Mask a regular-expression literal; an ambiguous one masks the rest of its line."""
        regex_end = _javascript_regex_end(self.text, start)
        if regex_end is None:
            end = _js_line_end(self.text, start)
            self.spans.append((start, end))
            self.incomplete = True
            return end
        self.spans.append((start, regex_end))
        return regex_end

    def _code(self, i: int, mode: str, depth: int) -> int:
        """Walk code or an expression body, tracking where a regular expression can start."""
        text, size = self.text, self.size
        member_at = -1
        word_at = word_end = -1
        while i < size:
            ch = text[i]
            if ch in "/\"'":
                i = self._code_comment_or_literal(i)
                continue
            mode_exit = self._code_mode_transition(i, ch, mode, depth, word_at, word_end)
            if mode_exit is not None:
                return mode_exit
            if ch.isalpha() or ch in "_$":
                i, word_at, word_end = self._code_identifier(i, member_at, word_at, word_end)
            elif ch.isdigit():
                i = self._code_number(i)
            else:
                i, member_at = self._code_punctuation(i, ch, member_at)
        return i

    def _code_comment_or_literal(self, i: int) -> int:
        text = self.text
        if text.startswith("//", i):
            end = _js_line_end(text, i + 2)
            self.spans.append((i, end))
            return end
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return self._unterminated(i)
            self.spans.append((i, end + 2))
            return end + 2
        if text[i] in {'"', "'"}:
            next_i = self._string(i)
            self.can_start_regex[-1] = False
            self.control_pending[-1] = False
            return next_i
        if self.can_start_regex[-1]:
            next_i = self._regex(i)
            self.can_start_regex[-1] = False
            self.control_pending[-1] = False
            return next_i
        self.can_start_regex[-1] = True
        self.control_pending[-1] = False
        return i + (2 if text.startswith("/=", i) else 1)

    def _code_mode_transition(
        self, i: int, ch: str, mode: str, depth: int, word_at: int, word_end: int
    ) -> int | None:
        if ch == "`":
            self.spans.append((i, i + 1))
            self.modes.append(("template", 0))
            self.can_start_regex[-1] = False
            self.control_pending[-1] = False
            return i + 1
        if mode in {"interpolation", "jsx_expression"}:
            if ch == "{":
                self.modes[-1] = (mode, depth + 1)
                self.can_start_regex[-1] = True
                return i + 1
            if ch == "}":
                if depth == 1:
                    self._leave_expression(i, mode)
                else:
                    self.modes[-1] = (mode, depth - 1)
                    self.can_start_regex[-1] = False
                    self._flag_slash_after_brace(i)
                return i + 1
        if ch == "<" and self.jsx:
            return self._code_jsx_open(i, word_at, word_end)
        return None

    def _code_jsx_open(self, i: int, word_at: int, word_end: int) -> int | None:
        text = self.text
        if not self.can_start_regex[-1] or (i > 0 and text[i - 1] == "<"):
            return None
        opened = _jsx_open_tag(text, i, self.budget)
        if opened is None:
            return None
        if self.implicit_jsx and word_at >= 0 and _skip_trivia(text, word_end) == i:
            before = text[word_at - 1] if word_at else " "
            if (
                text[word_at:word_end] not in _ELEMENT_PREFIX_WORDS
                or before in "\\}\u200c\u200d"
                or ("a" + before).isidentifier()
            ):
                self.incomplete = True
        self.pending_jsx_tags.append(opened[0])
        self.modes.append(("jsx_tag", i))
        self.can_start_regex[-1] = False
        self.control_pending[-1] = False
        return opened[1]

    def _code_identifier(
        self, start: int, member_at: int, word_at: int, word_end: int
    ) -> tuple[int, int, int]:
        text, size = self.text, self.size
        i = start + 1
        while i < size and (text[i].isalnum() or text[i] in "_$"):
            i += 1
        word = text[start:i]
        if start == member_at:
            self.can_start_regex[-1] = False
            self.control_pending[-1] = False
            return i, word_at, word_end
        self.can_start_regex[-1] = word in _REGEX_PREFIX_WORDS and (
            word != "of" or not self.can_start_regex[-1]
        )
        self.control_pending[-1] = word in _CONTROL_HEADS
        if word in _AMBIGUOUS_REGEX_WORDS:
            following = _skip_trivia(text, i)
            if 0 <= following < size and text[following] == "/":
                self.incomplete = True
        return i, start, i

    def _code_number(self, i: int) -> int:
        text, size = self.text, self.size
        i += 1
        while i < size and (text[i].isalnum() or text[i] in "._"):
            i += 1
        self.can_start_regex[-1] = False
        self.control_pending[-1] = False
        return i

    def _code_punctuation(self, i: int, ch: str, member_at: int) -> tuple[int, int]:
        size = self.size
        if ch == "(":
            self.control_parens[-1].append(self.control_pending[-1])
            self.control_pending[-1] = False
            self.can_start_regex[-1] = True
            return i + 1, member_at
        if ch == ")":
            self.can_start_regex[-1] = self.control_parens[-1].pop() if self.control_parens[-1] else False
            self.control_pending[-1] = False
            return i + 1, member_at
        if ch in "[,{":
            self.can_start_regex[-1] = True
            self.control_pending[-1] = False
            return i + 1, member_at
        if ch in "]}":
            self.can_start_regex[-1] = False
            self.control_pending[-1] = False
            if ch == "}":
                self._flag_slash_after_brace(i)
            return i + 1, member_at
        if ch == ".":
            return self._code_dot(i)
        return self._code_operator_or_other(i, ch, size), member_at

    def _code_dot(self, i: int) -> tuple[int, int]:
        text, size = self.text, self.size
        self.control_pending[-1] = False
        self.can_start_regex[-1] = False
        i += 1
        if i < size and (text[i].isalpha() or text[i] in "_$"):
            return i, i
        if text.startswith("..", i):
            self.can_start_regex[-1] = True
            return i + 2, -1
        return i, _property_name_start(text, i)

    def _code_operator_or_other(self, i: int, ch: str, size: int) -> int:
        text = self.text
        if ch in "+-" and i + 1 < size and text[i + 1] == ch:
            self.control_pending[-1] = False
            return i + 2
        if (
            ch == "!"
            and self.typescript
            and not self.can_start_regex[-1]
            and not text.startswith("!=", i)
            and _follows_operand_on_same_line(text, i)
        ):
            self.control_pending[-1] = False
            return i + 1
        if ch in ";:=!?%~^&|*<>+-":
            self.can_start_regex[-1] = True
            self.control_pending[-1] = False
            return i + 1
        if not ch.isspace():
            self.control_pending[-1] = False
        return i + 1
