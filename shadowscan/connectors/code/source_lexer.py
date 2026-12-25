"""Bounded polyglot non-code range lexer for Go, Rust, JVM, .NET, Ruby, PHP, Swift, and Dart.

Extracted from ``source_ranges.py`` so both the Python/JavaScript range walkers
and the polyglot ``_SourceLexer`` remain well below the 2,000-line module
budget and 15-branch function complexity ceiling.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass

from shadowscan.signatures.matcher import MatchTimeoutError, pattern_timeout

# Repeated probes of a JSX tag or a regex after an ambiguous slash may each
# rescan the rest of a line. Limit a walk to a fixed floor plus a multiple of
# its input length, so ordinary files of any size can finish in linear time.
_LOOKAHEAD_FLOOR = 65_536
_LOOKAHEAD_PER_CHARACTER = 4


class _LookaheadBudget:
    """The look-ahead allowance of one lexical walk; exhausting it raises ``MatchTimeoutError``.

    The connector reports that as an incomplete scan of the file, like the other bounded analyses.
    The per-file time budget is checked at the same points.
    """

    __slots__ = ("language", "remaining")

    def __init__(self, size: int, *, language: str = "JavaScript") -> None:
        self.language = language
        self.remaining = _LOOKAHEAD_FLOOR + _LOOKAHEAD_PER_CHARACTER * size

    def spend(self, count: int) -> None:
        self.remaining -= count
        if self.remaining < 0:
            raise MatchTimeoutError(f"{self.language} lexical analysis look-ahead budget exceeded")
        pattern_timeout()


_RUBY_BLOCK_END = re.compile(r"(?m)^=end(?:\s|$)")


@dataclass
class _Literal:
    start: int
    close: str
    escaped: bool = True
    verbatim: bool = False
    interpolation: str = ""
    multiline: bool = False
    raw_dollars: int = 0
    trailing_flags: str = ""
    in_char_class: bool = False


@dataclass
class _Expression:
    close: str
    depth: int = 1
    close_width: int = 1


# Where a ``//`` or ``#`` comment ends. One search per comment finds its end: a pattern that scanned
# ahead for a terminator and then looked for an earlier escape would rescan the rest of the file for
# every comment that an escape ends early.
_COMMENT_END_LF = re.compile("\n")
_COMMENT_END_CR = re.compile("[\n\r]")
# C# new-line characters also include NEL, LINE SEPARATOR and PARAGRAPH SEPARATOR.
_COMMENT_END_UNICODE = re.compile("[\n\r\x85\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]")
# javac translates Unicode escapes before it lexes (JLS 3.3): a backslash preceded by an even number of
# backslashes, one or more "u" and four hex digits. A run of backslashes is matched only from its start
# and possessively, so the search is linear however long the run.
_JAVA_UNICODE_ESCAPE = re.compile(r"(?<!\\)(\\++)u++([0-9A-Fa-f]{4})")
# A PHP line comment also ends at a closing tag: `// note ?> html <?php code();` leaves PHP mode.
_COMMENT_END_PHP = re.compile(r"[\n\r]|\?>")
# Rust raw strings: r"", byte br"" and C cr"" (Rust 1.77), with up to 255 "#".
_RUST_RAW = re.compile(r'(?:br|rb|cr|r)(#{0,255})"')
# A Rust character escape longer than two characters: \x7F, or \u{201C} with any "_" separators
# (\u{1_F600}). The class excludes quotes, so scans from different quotes never overlap.
_RUST_LONG_CHAR_ESCAPE = re.compile(r"\\x[0-9A-Fa-f]{2}|\\u\{[0-9A-Fa-f_]*+\}")
# An F# character literal: one character, a simple escape, or a unicode/trigraph escape.
_FSHARP_CHAR = re.compile(
    r"'(?:[^\\'\r\n]|\\(?:u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|x[0-9A-Fa-f]{2}|\d{3}|[^\r\n]))'"
)
# A Scala character literal: one character, a simple/octal escape, or a Unicode escape.
_SCALA_CHAR = re.compile(r"'(?:[^\\'\r\n]|\\(?:u+[0-9A-Fa-f]{4}|[0-7]{1,3}|[^\r\n]))'")
# A Swift raw string opens with 1-255 "#" and a quote. Possessive, so that a long run of "#" costs one
# bounded pass at each position in C instead of 255 steps of Python (13 s for a megabyte of "#").
_SWIFT_RAW_OPEN = re.compile(r'#{1,255}+(?=")')
_RUBY_HEREDOC = re.compile(r"<<[-~]?(['\"]?)([A-Za-z_]\w*)\1")
_PHP_HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1")
_GO_IMPORT_BLOCK = re.compile(r"import\s*\(")
_MAX_GO_IMPORT_PREFIX = 4096
_RUBY_PERCENT_PAIRS = {"{": "}", "[": "]", "(": ")", "<": ">"}
_RUBY_PERCENT_RAW_KINDS = frozenset({"q", "w", "i", "s"})
_RUBY_PERCENT_INTERP_KINDS = frozenset({"Q", "W", "I", "r", "x"})
_RUBY_REGEX_FLAGS = "imxoneus"
_RUBY_REGEX_KEYWORDS = frozenset(
    {
        "and",
        "begin",
        "break",
        "case",
        "do",
        "else",
        "elsif",
        "if",
        "in",
        "next",
        "not",
        "or",
        "raise",
        "return",
        "then",
        "unless",
        "until",
        "when",
        "while",
        "yield",
    }
)
_RUBY_METHOD_DEF_KEYWORDS = frozenset({"alias", "def", "undef"})
_RUBY_SPECIAL_GLOBALS = frozenset({"'", '"', "`", "/", "#", "$", "?"})
_RUBY_AMBIGUOUS_SLASH_OPENER = re.compile(r"['\"`#%<]")
# Languages whose string literals can carry a prefix (see ``_literal_prefix``).
_PREFIXED_LITERALS = frozenset({"dotnet", "dart", "rust", "swift"})


def _comment_end_pattern(language: str, dialect: str | None) -> re.Pattern[str]:
    """Return the pattern that finds where a ``//`` or ``#`` comment in ``language`` ends.

    Go, Rust and Ruby compilers treat a bare CR as white space; the others end the
    comment there, and C# also at NEL and the Unicode line and paragraph separators.
    """
    if language in {"go", "rust", "ruby"}:
        return _COMMENT_END_LF
    if language == "dotnet":
        return _COMMENT_END_UNICODE
    if language == "php":
        return _COMMENT_END_PHP
    # Java's escaped line breaks (`// note \u000a import x;`) are translated before lexing
    # (_translated_java_ranges), so the comment then ends at a real one.
    return _COMMENT_END_CR


def _run_end(text: str, start: int, char: str) -> int:
    end = start
    size = len(text)
    while end < size and text[end] == char:
        end += 1
    return end


def _ruby_percent_end(text: str, start: int) -> tuple[int, bool] | None:
    """Return ``(end, complete)`` for a Ruby percent literal at ``start``, or ``None``.

    ``%q``, ``%w``, ``%i`` and ``%s`` are inert even when they contain ``#{``.
    ``%Q``, ``%W``, ``%I``, ``%r`` and ``%x`` can contain executable interpolation;
    when ``#{`` is present, mask through EOF and mark incomplete (fail closed),
    matching the repository's multiline interpolation contract.
    """
    if start + 2 >= len(text) or text[start] != "%":
        return None
    kind = text[start + 1]
    if kind not in _RUBY_PERCENT_RAW_KINDS and kind not in _RUBY_PERCENT_INTERP_KINDS:
        return None
    if start and (text[start - 1].isalnum() or text[start - 1] in "_$.)]}"):
        return None
    opener = text[start + 2]
    if not opener.isascii() or opener.isalnum() or opener.isspace() or opener == "\\":
        return None
    closer = _RUBY_PERCENT_PAIRS.get(opener, opener)
    interpolated = kind in _RUBY_PERCENT_INTERP_KINDS
    depth = 1
    i = start + 3
    size = len(text)
    while i < size:
        if text[i] == "\\":
            i += 2
            continue
        if interpolated and text.startswith("#{", i):
            return size, False
        if opener != closer and text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                end = i + 1
                if kind == "r":
                    while end < size and text[end] in _RUBY_REGEX_FLAGS:
                        end += 1
                return end, True
        i += 1
    return size, False


def _ruby_line_regex_end(text: str, slash: int, budget: _LookaheadBudget) -> int | None:
    """Return the end of a single-line ``/.../flags`` candidate at ``slash``, or None if unclosed."""
    i = slash + 1
    size = len(text)
    in_class = False
    while i < size and text[i] not in "\r\n":
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "[" and not in_class:
            in_class = True
        elif text[i] == "]" and in_class:
            in_class = False
        elif text[i] == "/" and not in_class:
            end = i + 1
            while end < size and text[end] in _RUBY_REGEX_FLAGS:
                end += 1
            budget.spend(end - slash)
            return end
        i += 1
    budget.spend(i - slash)
    return None


def _other_source_ranges(text: str, language: str, dialect: str | None) -> tuple[list[tuple[int, int]], bool]:
    """Mask inert text in source with a bounded lexical walk, preserving offsets.

    This is a lexical filter, not a language parser. Interpolation expressions
    remain executable, and an unterminated comment/literal marks the source
    incomplete. Go imports are special: their signatures start at the opening
    quote of the import path, so those quoted paths stay visible to matching.
    """
    if language == "java" and dialect == ".java" and "\\u" in text:
        translation = _java_unicode_translation(text)
        if translation is not None:
            return _translated_java_ranges(text, *translation)
    if language == "php" and "#[" in text:
        return _php_ranges(text, dialect)
    return _SourceLexer(text, language, dialect).run()


def _php_ranges(text: str, dialect: str | None) -> tuple[list[tuple[int, int]], bool]:
    """Lex PHP with "#[" read as a PHP 8 attribute and as the line comment it is before PHP 8.

    The scanner cannot tell which version runs a file, and the readings can mask different code: in
    `#[TODO] don't call this`, the apostrophe opens a string in the PHP 8 reading that a later one closes,
    and a file can even be valid in both versions with code that only PHP 7 runs inside a PHP 8
    attribute's string. Only what both readings mask stays masked. When the PHP 7 reading leaves a string
    or a here-document open at the end of the file and the PHP 8 reading does not, PHP 7 cannot run the
    file and the PHP 8 reading is used alone (a multi-line attribute string). The reverse is not trusted:
    a PHP 8 construct this lexer misreads can leave the PHP 8 reading open, so the walk stays incomplete.
    """
    attributes = _SourceLexer(text, "php", dialect)
    spans, incomplete = attributes.run()
    comments = _SourceLexer(text, "php", dialect, php_attributes=False)
    comment_spans, comment_incomplete = comments.run()
    if comment_spans == spans:
        return spans, incomplete or comment_incomplete
    if comments.unterminated_literal and not attributes.unterminated_literal:
        return spans, incomplete
    return _common_spans(spans, comment_spans), incomplete or comment_incomplete


def _merged_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _common_spans(first: list[tuple[int, int]], second: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return the sorted spans of the text that both ``first`` and ``second`` mask."""
    first, second = _merged_spans(first), _merged_spans(second)
    common: list[tuple[int, int]] = []
    i = j = 0
    while i < len(first) and j < len(second):
        start, end = max(first[i][0], second[j][0]), min(first[i][1], second[j][1])
        if start < end:
            common.append((start, end))
        if first[i][1] < second[j][1]:
            i += 1
        else:
            j += 1
    return common


def _java_unicode_translation(text: str) -> tuple[str, list[int], list[int]] | None:
    """Translate Java Unicode escapes as javac does before it lexes; None when there are none.

    Returns the translated text, the offset in ``text`` of each translated
    character followed by ``len(text)``, and the translated offsets of the
    characters that escapes produced. A character an escape produces does not
    start another escape (``\\u005cu0041`` is a backslash, then ``u0041``).
    """
    pieces: list[str] = []
    origin: list[int] = []
    produced: list[int] = []
    previous = 0
    for match in _JAVA_UNICODE_ESCAPE.finditer(text):
        if not len(match[1]) % 2:
            continue  # the backslash before "u" is escaped by the one before it
        start = match.end(1) - 1
        pieces.append(text[previous:start])
        origin.extend(range(previous, start))
        produced.append(len(origin))
        pieces.append(chr(int(match[2], 16)))
        origin.append(start)
        previous = match.end()
    if not produced:
        return None
    pieces.append(text[previous:])
    origin.extend(range(previous, len(text) + 1))
    return "".join(pieces), origin, produced


def _translated_java_ranges(
    text: str, translated: str, origin: list[int], produced: list[int]
) -> tuple[list[tuple[int, int]], bool]:
    """Lex the translated source, as javac reads it, and map its spans back onto ``text``.

    ``\\u002a/`` closes a block comment, ``\\u0022`` a string and ``\\u000a`` a line
    comment: read as written, each would mask the code after it. Matchers still
    read ``text`` as written, so an escape that spells a printable ASCII
    character in code (``\\u0069mport``) hides that code from them: the lexical
    analysis is incomplete. Escapes inside literals and comments, of blanks and
    of other characters (``caf\\u00e9``) need nothing.
    """
    lexer = _SourceLexer(translated, "java", ".java")
    spans, incomplete = lexer.run()
    starts = [start for start, _ in spans]
    for position in produced:
        character = translated[position]
        if character.isascii() and not character.isspace():
            index = bisect_right(starts, position) - 1
            if index < 0 or position >= spans[index][1]:
                incomplete = True
                break
    return [(origin[start], origin[end]) for start, end in spans], incomplete


def _block_comment_end(text: str, start: int, opener: str, closer: str, *, nested: bool) -> tuple[int, bool]:
    """Return the end of the block comment opened at ``start`` and whether it closed."""
    depth = 1
    j = start + len(opener)
    size = len(text)
    while j < size and depth:
        if nested and text.startswith(opener, j):
            depth += 1
            j += len(opener)
        elif text.startswith(closer, j):
            depth -= 1
            j += len(closer)
        else:
            j += 1
    return j, not depth


def _dotnet_prefix(text: str, i: int) -> tuple[str, int]:
    """Return ``(prefix, skip_to)`` for C#/F# at ``i`` in amortized O(1) over long ``$`` runs."""
    if text[i] == "$":
        j = _run_end(text, i, "$")
        if text.startswith('"""', j):
            return text[i:j], i
        if j - i == 1:
            if text.startswith('@"', j):
                return "$@", i
            if j < len(text) and text[j] == '"':
                return "$", i
            return "", j
        if text.startswith('@"', j) or (j < len(text) and text[j] == '"'):
            return "", j - 1
        return "", j
    if text[i] == "@":
        if text.startswith('@$"', i):
            return "@$", i
        if text.startswith('@"', i):
            return "@", i
    return "", i


def _literal_prefix(text: str, i: int, language: str) -> tuple[str, int]:
    """Return ``(prefix, skip_to)`` at ``i``; ``skip_to > i`` skips a non-prefix ``$`` run linearly."""
    if language == "dotnet":
        return _dotnet_prefix(text, i)
    if language == "dart" and text.startswith(("r'", 'r"'), i):
        return "r", i
    if language == "rust" and text.startswith(('b"', "b'"), i):
        return "b", i
    if language == "swift" and text[i] == "#":
        raw = _SWIFT_RAW_OPEN.match(text, i)
        if raw is not None:
            return raw.group(), i
    return "", i


def _open_literal(
    text: str,
    i: int,
    q: int,
    prefix: str,
    language: str,
    dialect: str | None,
) -> tuple[_Literal, int]:
    """Return the literal opened by ``prefix`` at ``i`` and the quote at ``q``, and the index after it."""
    quote = text[q]
    # C# raw string literals open with three or more quotes and no "@": `@"""x"" y"` is a verbatim string
    # whose text starts with an escaped quote. F# triple-quoted strings always use fixed 3-quote delimiters.
    verbatim_dotnet = language == "dotnet" and "@" in prefix
    if language == "dotnet" and quote == '"' and not verbatim_dotnet and text.startswith('"""', q):
        q_end = q + 3 if dialect == ".fs" else _run_end(text, q, '"')
        opener = text[q:q_end]
        dollars = len(prefix)
        return (
            _Literal(
                i,
                opener,
                escaped=False,
                interpolation="{" if dollars else "",
                multiline=True,
                # F# FS-1132 preserves doubled-brace escapes with a single dollar.
                # Only extended F# forms use the C# raw brace rules.
                raw_dollars=0 if dialect == ".fs" and dollars == 1 else dollars,
            ),
            q_end,
        )
    triple = quote == '"' and language in {"java", "swift", "dart", "ruby"} and text.startswith('"""', q)
    if quote == "'" and language in {"dart", "ruby"} and text.startswith("'''", q):
        triple = True
    opener = quote * (3 if triple else 1)
    close = opener + (prefix if language == "swift" and prefix.startswith("#") else "")
    interpolation = _literal_interpolation_token(quote, prefix, language, dialect)
    raw_jvm_triple = triple and dialect in {".kt", ".kts", ".scala"}
    # Single-line Scala `raw"..."` honors `\"` and `\\` to protect the closing quote, but unlike
    # `s"..."` does not treat `\$` as an escape (`\${expr}` still interpolates `expr`).
    raw_scala_single = dialect == ".scala" and prefix == "raw" and not triple
    escaped = quote != "`" and not (
        prefix == "r" or "@" in prefix or prefix.startswith("#") or raw_jvm_triple or raw_scala_single
    )
    literal = _Literal(
        i,
        close,
        escaped=escaped,
        verbatim="@" in prefix,
        interpolation=interpolation,
        multiline=triple or quote == "`" or "@" in prefix or _spans_lines(quote, language, dialect),
    )
    return literal, q + len(opener)


def _literal_interpolation_token(quote: str, prefix: str, language: str, dialect: str | None) -> str:
    if dialect == ".scala":
        return "$" if prefix else ""
    if (language == "dart" and prefix != "r") or dialect in {".kt", ".kts"}:
        return "${"
    if language == "swift":
        return "\\" + prefix + "(" if prefix.startswith("#") else "\\("
    if language == "dotnet" and "$" in prefix:
        return "{"
    if language == "ruby" and quote == '"':
        return "#{"
    if language == "php" and quote == '"':
        return "{$"
    return ""


def _spans_lines(quote: str, language: str, dialect: str | None) -> bool:
    """Whether an ordinary (single-quote or double-quote) literal of ``language`` may contain a line break."""
    if language == "rust":
        return quote == '"'
    if language == "php":
        return quote in {'"', "'"}
    return language == "dotnet" and dialect == ".fs" and quote == '"'


class _SourceLexer:
    """One bounded lexical walk for ``_other_source_ranges``.

    ``run`` dispatches on the innermost mode; each mode method consumes input
    until the mode stack changes and returns the next index. ``stopped`` is
    set when an unterminated comment or literal masks the rest of the source.
    """

    __slots__ = (
        "allow_ruby_fork",
        "comment_end",
        "dialect",
        "force_ruby_slash",
        "go_import_block",
        "heredocs",
        "incomplete",
        "language",
        "line_checked_through",
        "line_start",
        "modes",
        "php_attributes",
        "php_code",
        "ruby_can_regex",
        "ruby_command_call",
        "ruby_lookahead",
        "ruby_member_dot",
        "ruby_method_def",
        "ruby_paren_depth",
        "ruby_trimmed_end",
        "size",
        "spans",
        "stopped",
        "text",
    )

    def __init__(
        self,
        text: str,
        language: str,
        dialect: str | None,
        *,
        php_attributes: bool = True,
        allow_ruby_fork: bool = True,
        force_ruby_slash: tuple[int, bool] | None = None,
    ) -> None:
        self.text = text
        self.size = len(text)
        self.language = language
        self.dialect = dialect
        self.comment_end = _comment_end_pattern(language, dialect)
        self.spans: list[tuple[int, int]] = []
        self.modes: list[_Literal | _Expression] = []
        self.incomplete = False
        self.stopped = False
        self.go_import_block = False
        self.heredocs: list[str] = []
        self.line_start = 0
        self.line_checked_through = 0
        self.php_code = language != "php"
        self.php_attributes = php_attributes
        self.ruby_can_regex = True
        self.ruby_command_call = False
        self.ruby_method_def = False
        self.ruby_member_dot = False
        self.ruby_paren_depth = 0
        if language == "ruby" and allow_ruby_fork:
            self.ruby_lookahead = _LookaheadBudget(self.size, language="Ruby")
            self.ruby_trimmed_end = len(text.rstrip())
        self.allow_ruby_fork = allow_ruby_fork
        self.force_ruby_slash = force_ruby_slash

    def _leading_shebang_end(self) -> int:
        """Return end offset of a leading ``#!`` line when valid for ``self.language``, else ``0``."""
        if self.language in {"go", "php", "ruby"} or (self.language == "java" and self.dialect == ".java"):
            return 0
        text, size = self.text, self.size
        i = 1 if text.startswith("\ufeff") else 0
        if not text.startswith("#!", i):
            return 0
        if self.language == "rust":
            # In Rust, `#![...]` (even with trivia between `#!` and `[`) is an inner attribute, not a shebang.
            probe = i + 2
            while probe < size:
                if text[probe].isspace():
                    probe += 1
                elif text.startswith("//", probe):
                    probe = self._line_comment_end(probe + 2)
                elif text.startswith("/*", probe):
                    end_block, closed = _block_comment_end(text, probe, "/*", "*/", nested=True)
                    if not closed:
                        return 0
                    probe = end_block
                else:
                    break
            if probe < size and text[probe] == "[":
                return 0
        end = self._line_comment_end(i + 2)
        self.spans.append((i, end))
        return end

    def run(self) -> tuple[list[tuple[int, int]], bool]:
        modes = self.modes
        i = self._leading_shebang_end()
        while i < self.size:
            mode = modes[-1] if modes else None
            if self.language == "php" and not self.php_code:
                i = self._php_template(i)
            elif isinstance(mode, _Literal):
                i = self._literal(i, mode)
            else:
                i = self._code(i, mode)
            if self.stopped:
                return self.spans, True
        if modes or self.heredocs:
            self.incomplete = True
            for mode in modes:
                if isinstance(mode, _Literal):
                    self.spans.append((mode.start, self.size))
        return sorted(self.spans), self.incomplete

    @property
    def unterminated_literal(self) -> bool:
        """Whether the finished walk left a literal or a here-document open at the end of the input."""
        return bool(self.heredocs) or any(isinstance(mode, _Literal) for mode in self.modes)

    def _mask(self, start: int, end: int, closed: bool) -> int:
        """Mask an inert construct; one that never closes stops the walk."""
        self.spans.append((start, end))
        if closed:
            return end
        self.stopped = True
        return self.size

    def _line_before(self, index: int) -> str | None:
        # Check only source not visited by the preceding Go quote. Repeated
        # quotes on a very long line must not repeatedly scan/copy its prefix.
        newline = self.text.rfind("\n", self.line_checked_through, index)
        if newline >= 0:
            self.line_start = newline + 1
        self.line_checked_through = index
        if index - self.line_start > _MAX_GO_IMPORT_PREFIX:
            prefix = self.text[self.line_start : self.line_start + _MAX_GO_IMPORT_PREFIX]
            if prefix.isspace() or re.match(r"\s*import\b", prefix):
                self.incomplete = True  # Too long to classify as a Go import safely.
            return None
        return self.text[self.line_start : index]

    def _line_comment_end(self, start: int) -> int:
        """Return where the ``//`` or ``#`` comment at ``start`` ends: at its language's first line break."""
        match = self.comment_end.search(self.text, start)
        return self.size if match is None else match.start()

    def _php_template(self, i: int) -> int:
        """Mask template text up to and including the next PHP opening tag."""
        opening = self.text.find("<?", i)
        if opening < 0:
            self.spans.append((i, self.size))
            return self.size
        self.spans.append((i, opening + 2))
        self.php_code = True
        return opening + 2

    def _dotnet_raw_brace(self, i: int, mode: _Literal) -> tuple[int, bool]:
        """Handle ``{`` or ``}`` inside a C# interpolated raw string; ``True`` means mode switched."""
        char = self.text[i]
        j = _run_end(self.text, i, char)
        count = j - i
        if char == "}":
            if count >= mode.raw_dollars:
                self.incomplete = True
            return j, False
        if count < mode.raw_dollars:
            return j, False
        if count >= 2 * mode.raw_dollars:
            self.incomplete = True
            return j, False
        self.spans.append((mode.start, j))
        self.modes.append(_Expression("}", close_width=mode.raw_dollars))
        return j, True

    def _scala_interpolation(self, i: int, mode: _Literal) -> tuple[int, bool]:
        """Handle ``$`` inside a Scala interpolated string; ``True`` means an expression opened."""
        text, size = self.text, self.size
        if text.startswith("$$", i):
            return i + 2, False
        if text.startswith("${", i):
            self.spans.append((mode.start, i + 2))
            self.modes.append(_Expression("}"))
            return i + 2, True
        if i + 1 < size and (text[i + 1].isalpha() or text[i + 1] == "_"):
            j = i + 2
            while j < size and (text[j].isalnum() or text[j] == "_"):
                j += 1
            self.spans.append((mode.start, i + 1))
            mode.start = j
            return j, False
        self.incomplete = True
        return i + 1, False

    def _close_literal(self, end: int, mode: _Literal) -> int:
        if mode.trailing_flags:
            while end < self.size and self.text[end] in mode.trailing_flags:
                end += 1
        self.spans.append((mode.start, end))
        self.modes.pop()
        return end

    def _literal_close_at(self, i: int, mode: _Literal) -> int | None:
        """Return the end offset if ``mode`` closes at ``i``, or ``None`` if literal text continues."""
        text = self.text
        if self.language == "dotnet" and self.dialect != ".fs" and len(mode.close) >= 3 and not mode.verbatim:
            if text[i] != '"':
                return None
            j = _run_end(text, i, '"')
            if j - i < len(mode.close):
                return -j  # negative signals "skip inert quote run to j"
            if j - i > len(mode.close):
                self.incomplete = True
            return self._close_literal(j, mode)
        if mode.close == "/" and mode.in_char_class:
            return None
        if not text.startswith(mode.close, i):
            return None
        end = i + len(mode.close)
        if self.dialect == ".scala" and mode.close == '"""':
            end = _run_end(text, end, '"')
        return self._close_literal(end, mode)

    def _literal(self, i: int, mode: _Literal) -> int:
        """Walk literal text to its close or to the start of an interpolation expression."""
        text, size = self.text, self.size
        while i < size:
            if mode.raw_dollars and text[i] in "{}":
                i, switched = self._dotnet_raw_brace(i, mode)
                if switched:
                    return i
                continue
            if mode.interpolation == "$" and text[i] == "$":
                i, switched = self._scala_interpolation(i, mode)
                if switched:
                    return i
                continue
            if mode.interpolation and mode.interpolation != "$" and text.startswith(mode.interpolation, i):
                if mode.interpolation == "{" and text.startswith("{{", i):
                    i += 2
                    continue
                end = i + len(mode.interpolation)
                self.spans.append((mode.start, end))
                self.modes.append(_Expression(")" if mode.interpolation.endswith("(") else "}"))
                return end
            if mode.verbatim and text.startswith('""', i) and mode.close == '"':
                i += 2
            elif (mode.escaped and text[i] == "\\") or (
                mode.interpolation == "$" and mode.close == '"' and text.startswith(('\\"', "\\\\"), i)
            ):
                i = min(size, i + 2)
            elif mode.close == "/" and mode.trailing_flags and text[i] in "[]":
                mode.in_char_class = text[i] == "[" or (mode.in_char_class and text[i] != "]")
                i += 1
            elif (closed := self._literal_close_at(i, mode)) is not None:
                if closed < 0:
                    i = -closed
                    continue
                return closed
            elif not mode.multiline and text[i] in "\r\n":
                self.spans.append((mode.start, i))
                self.modes.pop()
                self.incomplete = True
                return i
            else:
                i += 1
        return i

    def _heredoc_line(self, i: int) -> int:
        """Mask one here-document line starting at ``i``; the pending marker's line closes it."""
        text, size, language, heredocs = self.text, self.size, self.language, self.heredocs
        marker = heredocs[0]
        end = text.find("\n", i)
        end = size if end < 0 else end
        line = text[i:end]
        # Since PHP 7.3 the closing marker may be indented, and code may follow it on its line (`EOT)];`):
        # it closes wherever it is not followed by a character that continues a name.
        closing = (
            re.compile(r"[ \t]*" + re.escape(marker) + r"(?![0-9A-Za-z_\x80-\U0010ffff])").match(text, i, end)
            if language == "php"
            else None
        )
        if closing is not None:
            heredocs.pop(0)
            self.spans.append((i, closing.end()))
            return closing.end()
        if language == "ruby" and line.strip() == marker:
            heredocs.pop(0)
        elif (language == "ruby" and "#{" in line) or (language == "php" and ("${" in line or "{$" in line)):
            # Interpolation inside a here-document needs language parsing.
            # Preserve the conservative mask and report incomplete analysis.
            self.incomplete = True
        self.spans.append((i, end))
        if end < size:
            return end + 1
        self.incomplete |= bool(heredocs)
        return end

    def _scala_single_quote(self, q: int) -> int:
        """Handle ``'`` at ``q`` in Scala: char literal ``'a'``, symbol ``'sym``, or Scala 3 ``'{``."""
        text, size = self.text, self.size
        if q > 0 and (text[q - 1].isalnum() or text[q - 1] in "_'"):
            return q + 1
        char_match = _SCALA_CHAR.match(text, q)
        if char_match is not None:
            self.spans.append((q, char_match.end()))
            return char_match.end()
        if q + 1 < size and text[q + 1] in "{[":
            return q + 1  # Scala 3 splice/quote ('{ expr } or '[ Type ])
        if q + 1 < size and (text[q + 1].isalpha() or text[q + 1] == "_"):
            end_id = q + 2
            while end_id < size and (text[end_id].isalnum() or text[end_id] == "_"):
                end_id += 1
            if end_id < size and text[end_id] == "'":
                self.incomplete = True
            return q + 1  # Scala 2 symbol literal ('symbol)
        self.incomplete = True
        return q + 1

    def _quote(self, i: int, q: int, prefix: str) -> tuple[int, bool]:
        """Handle the quote at ``q``; return the next index and whether a literal opened."""
        text, size, language = self.text, self.size, self.language
        quote = text[q]
        if quote == "`" and language != "go":
            return i + 1, False
        if quote == "'" and self.dialect == ".scala":
            return self._scala_single_quote(q), False
        if quote == "'" and language == "dotnet" and self.dialect == ".fs":
            if q > 0 and (text[q - 1].isalnum() or text[q - 1] in "_'"):
                return i + 1, False
            if _FSHARP_CHAR.match(text, q) is None:
                return i + 1, False
        if quote == "'" and language == "rust":
            char = q + 1
            escape = _RUST_LONG_CHAR_ESCAPE.match(text, char)
            if escape:
                char = escape.end()
            else:
                char += 2 if char < size and text[char] == "\\" else 1
            if char >= size or text[char] != "'":
                return i + 1, False
        if quote == '"' and language == "go":
            before = self._line_before(i)
            if before is not None and (
                re.fullmatch(r"\s*import\s+(?:[\w.]+\s+)?", before)
                or (self.go_import_block and re.fullmatch(r"\s*(?:[\w.]+\s*)?", before))
            ):
                i = q + 1
                while i < size and text[i] != '"' and text[i] not in "\r\n":
                    i += 2 if text[i] == "\\" else 1
                i += i < size and text[i] == '"'
                return i, False
        literal, end = _open_literal(text, i, q, prefix, language, self.dialect)
        if language == "ruby":
            self._set_ruby_operand()
        self.modes.append(literal)
        return end, True

    def _step_expression(self, i: int, mode: _Expression) -> tuple[int, bool]:
        """Advance brace/paren depth inside an interpolation expression; ``True`` exits ``_code``."""
        text = self.text
        if text[i] == mode.close:
            if mode.depth > 1:
                mode.depth -= 1
                return i + 1, False
            end = i + mode.close_width
            if mode.close_width > 1 and (run_end := _run_end(text, i, mode.close)) < end:
                self.incomplete = True
                return run_end, False
            self.spans.append((i, end))
            self.modes.pop()
            literal = self.modes[-1]
            assert isinstance(literal, _Literal)
            literal.start = end
            return end, True
        if text[i] == ("(" if mode.close == ")" else "{"):
            mode.depth += 1
            if self.language == "ruby":
                self.ruby_can_regex = True
                self.ruby_command_call = False
            return i + 1, False
        return i, False

    def _resolve_ambiguous_ruby_slash(self, slash: int) -> bool:
        """Compare regex vs division readings from ``slash`` when ``ident /.../`` holds an opener."""
        regex_walk = _SourceLexer(
            self.text,
            "ruby",
            self.dialect,
            allow_ruby_fork=False,
            force_ruby_slash=(slash, True),
        )
        reg_spans, reg_inc = regex_walk.run()
        div_walk = _SourceLexer(
            self.text,
            "ruby",
            self.dialect,
            allow_ruby_fork=False,
            force_ruby_slash=(slash, False),
        )
        div_spans, div_inc = div_walk.run()
        if div_spans == reg_spans:
            self.spans = reg_spans
            self.incomplete = reg_inc or div_inc
        elif div_inc and not reg_inc:
            self.spans = reg_spans
            self.incomplete = False
        else:
            self.spans = _common_spans(reg_spans, div_spans)
            self.incomplete = True
        self.modes.clear()
        self.heredocs.clear()
        return True

    def _set_ruby_operand(self) -> None:
        self.ruby_can_regex = False
        self.ruby_command_call = False
        self.ruby_method_def = False
        self.ruby_member_dot = False

    def _ruby_heredoc_allowed(self, i: int) -> bool:
        """Whether ``<<`` at ``i`` may open a Ruby heredoc (expression start or command argument)."""
        return self.ruby_can_regex or (self.ruby_command_call and i > 0 and self.text[i - 1] in " \t")

    def _step_ruby_char_or_symbol(self, i: int) -> int | None:
        text, size = self.text, self.size
        ch = text[i]
        if ch == "$" and i + 1 < size and text[i + 1] in _RUBY_SPECIAL_GLOBALS:
            self._set_ruby_operand()
            return i + 2
        if (
            ch == "?"
            and self.ruby_can_regex
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
            and i + 1 < size
            and not text[i + 1].isspace()
        ):
            step = 3 if text[i + 1] == "\\" and i + 2 < size else 2
            if not (step == 2 and i + 2 < size and (text[i + 2].isalnum() or text[i + 2] == "_")):
                self._set_ruby_operand()
                return min(size, i + step)
        if ch != ":" or (i > 0 and (text[i - 1].isalnum() or text[i - 1] in "_:")):
            return None
        if text.startswith("::", i):
            self.ruby_can_regex = False
            self.ruby_command_call = False
            self.ruby_member_dot = True
            return i + 2
        if text.startswith(":/", i):
            self._set_ruby_operand()
            return i + 2
        if i + 1 < size and text[i + 1] in {'"', "'"}:
            self.ruby_command_call = False
            return i + 1
        if i + 1 < size and (text[i + 1].isalpha() or text[i + 1] in "_@$"):
            j = i + 2
            while j < size and (text[j].isalnum() or text[j] in "_?!"):
                j += 1
            self._set_ruby_operand()
            return j
        return None

    def _step_ruby_word(self, i: int) -> int:
        text, size = self.text, self.size
        j = i + 1
        while j < size and (text[j].isalnum() or text[j] in "_@"):
            j += 1
        if j < size and text[j] in "?!" and not text.startswith("!=", j):
            j += 1
        word = text[i:j]
        is_member = self.ruby_member_dot or self.ruby_method_def
        self.ruby_member_dot = False
        self.ruby_method_def = not is_member and word in _RUBY_METHOD_DEF_KEYWORDS
        self.ruby_can_regex = not is_member and word in _RUBY_REGEX_KEYWORDS
        self.ruby_command_call = not self.ruby_can_regex and not self.ruby_method_def
        if self.ruby_can_regex or self.ruby_method_def or not self.allow_ruby_fork:
            return j
        k = j
        while k < size and text[k] in " \t":
            k += 1
        if k > j and k + 1 < size and text[k] == "/" and not text[k + 1].isspace() and text[k + 1] != "=":
            cand_end = _ruby_line_regex_end(text, k, self.ruby_lookahead)
            if cand_end is not None:
                # A final bare slash cannot divide without a right operand. A following
                # identifier might be an operand, even if it spells valid regex flags.
                if text[cand_end - 1] == "/" and cand_end == self.ruby_trimmed_end:
                    self.ruby_can_regex = True
                elif _RUBY_AMBIGUOUS_SLASH_OPENER.search(text, k + 1, cand_end - 1):
                    if self._resolve_ambiguous_ruby_slash(k):
                        return size
        return j

    def _step_ruby_punct(self, i: int) -> int:
        text, size = self.text, self.size
        ch = text[i]
        if ch in " \t":
            return i + 1
        if ch == "\n":
            if self.ruby_paren_depth == 0:
                self.ruby_can_regex = True
            self.ruby_member_dot = False
            self.ruby_command_call = False
            return i + 1
        if ch.isspace():
            self.ruby_command_call = False
            return i + 1
        special = self._step_ruby_char_or_symbol(i)
        if special is not None:
            return special
        if ch.isalpha() or ch in "_@":
            return self._step_ruby_word(i)
        if ch.isdigit():
            j = i + 1
            while j < size and (text[j].isalnum() or text[j] == "_"):
                j += 1
            self._set_ruby_operand()
            return j
        if ch in "([{":
            self.ruby_paren_depth += 1
            self.ruby_can_regex = True
            self.ruby_command_call = False
            self.ruby_member_dot = False
            return i + 1
        if ch in ")]}":
            self.ruby_paren_depth = max(0, self.ruby_paren_depth - 1)
            self._set_ruby_operand()
            return i + 1
        if ch == ".":
            self.ruby_command_call = False
            if text.startswith("...", i):
                self.ruby_can_regex = True
                return i + 3
            if text.startswith("..", i):
                self.ruby_can_regex = True
                return i + 2
            self.ruby_can_regex = False
            self.ruby_member_dot = True
            return i + 1
        self.ruby_can_regex = ch in ";,=+-*%&|^~!?<>:" and not self.ruby_method_def
        self.ruby_command_call = False
        self.ruby_method_def = False
        self.ruby_member_dot = False
        return i + 1

    def _step_ruby(self, i: int) -> tuple[int, bool]:
        """Handle Ruby block comments, heredocs, percent literals and ``/.../`` regexes."""
        text, size = self.text, self.size
        if (
            (i == 0 or text[i - 1] == "\n")
            and text.startswith("=begin", i)
            and (i + 6 == size or text[i + 6].isspace())
        ):
            end_marker = _RUBY_BLOCK_END.search(text, i + 6)
            if end_marker is None:
                return self._mask(i, size, False), False
            self.ruby_can_regex = True
            self.ruby_command_call = False
            return self._mask(i, end_marker.end(), True), False
        if text.startswith("<<", i) and self._ruby_heredoc_allowed(i):
            heredoc = _RUBY_HEREDOC.match(text, i)
            if heredoc:
                self.heredocs.append(heredoc.group(2))
                self._set_ruby_operand()
                return heredoc.end(), False
        percent = _ruby_percent_end(text, i)
        if percent is not None:
            self._set_ruby_operand()
            return self._mask(i, *percent), False
        if text[i] == "/":
            forced = self.force_ruby_slash
            is_regex = (
                forced[1]
                if forced is not None and forced[0] == i
                else (self.ruby_can_regex and not self.ruby_method_def and not text.startswith("/=", i))
            )
            if is_regex:
                self._set_ruby_operand()
                self.modes.append(
                    _Literal(
                        i,
                        "/",
                        escaped=True,
                        interpolation="#{",
                        multiline=True,
                        trailing_flags=_RUBY_REGEX_FLAGS,
                    )
                )
                return i + 1, True
            step = 2 if text.startswith("/=", i) else 1
            self.ruby_can_regex = not self.ruby_method_def
            self.ruby_command_call = False
            self.ruby_method_def = False
            self.ruby_member_dot = False
            return i + step, False
        if text[i] in {'"', "'", "#"}:
            return i, False
        return self._step_ruby_punct(i), False

    def _step_language_construct(self, i: int) -> tuple[int, bool]:
        """Handle PHP tags/heredocs, Go import blocks, F# comments, Rust raw strings and Scala prefixes."""
        text, size, language, dialect = self.text, self.size, self.language, self.dialect
        if language == "php" and text.startswith("?>", i):
            self.spans.append((i, i + 2))
            self.php_code = False
            return i + 2, True
        if language == "php" and text.startswith("<<<", i):
            heredoc = _PHP_HEREDOC.match(text, i)
            if heredoc:
                self.heredocs.append(heredoc.group(2))
                return heredoc.end(), False
        if (
            language == "go"
            and text.startswith("import", i)
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
        ):
            match = _GO_IMPORT_BLOCK.match(text, i)
            if match:
                self.go_import_block = True
                return match.end(), False
        if language == "go" and self.go_import_block and text[i] == ")":
            self.go_import_block = False
        if dialect == ".fs" and text.startswith("(*", i):
            return self._mask(i, *_block_comment_end(text, i, "(*", "*)", nested=True)), False
        if language == "rust" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            raw = _RUST_RAW.match(text, i)
            if raw:
                close = '"' + raw.group(1)
                end = text.find(close, raw.end())
                if end < 0:
                    return self._mask(i, size, False), False
                return self._mask(i, end + len(close), True), False
        if (
            dialect == ".scala"
            and (text[i].isalpha() or text[i] == "_")
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_$"))
        ):
            j = i + 1
            while j < size and (text[j].isalnum() or text[j] == "_"):
                j += 1
            if j < size and text[j] == '"':
                end, opened = self._quote(i, j, text[i:j])
                return end, opened
            return j, False
        return i, False

    def _code(self, i: int, mode: _Expression | None) -> int:
        """Walk code or an interpolation expression until a literal opens, it closes or PHP code ends."""
        text, size, language, dialect = self.text, self.size, self.language, self.dialect
        spans, heredocs = self.spans, self.heredocs
        while i < size:
            if mode is not None and text[i] in {mode.close, "(" if mode.close == ")" else "{"}:
                i, exited = self._step_expression(i, mode)
                if exited:
                    return i
                continue
            if heredocs and (i == 0 or text[i - 1] == "\n"):
                i = self._heredoc_line(i)
                continue
            if language == "ruby":
                next_i, exited = self._step_ruby(i)
                if exited:
                    return next_i
                if next_i != i or self.stopped:
                    i = next_i
                    continue
            else:
                next_i, exited = self._step_language_construct(i)
                if exited:
                    return next_i
                if next_i != i or self.stopped:
                    i = next_i
                    continue

            if (language != "ruby" and text.startswith("//", i)) or (
                language in {"ruby", "php"}
                and text[i] == "#"
                # PHP 8 opens an attribute with "#[": code, and its strings can span lines.
                and not (language == "php" and self.php_attributes and text.startswith("#[", i))
            ):
                end = self._line_comment_end(i)
                spans.append((i, end))
                i = end
                continue
            if language != "ruby" and text.startswith("/*", i):
                nested = language in {"rust", "swift", "dart"} or dialect in {".kt", ".kts", ".scala"}
                i = self._mask(i, *_block_comment_end(text, i, "/*", "*/", nested=nested))
                continue

            prefix, skip_to = (
                _literal_prefix(text, i, language) if language in _PREFIXED_LITERALS else ("", i)
            )
            if skip_to > i:
                i = skip_to
                continue
            q = i + len(prefix)
            if q < size and text[q] in {'"', "'", "`"}:
                i, opened = self._quote(i, q, prefix)
                if opened:
                    return i
                continue
            i += 1
        return i
