"""Differential lexer oracle comparing ``noncode_ranges`` against tree-sitter (ADR-004 Option C).

ShadowScan keeps its runtime free of native C extensions by lexing non-Python source files in pure
Python under strict input and time budgets. This developer/CI oracle parses the bundled evaluation
corpora, test fixtures, a polyglot dialect suite, and any user-supplied paths with ``tree-sitter``
reference grammars (hash-locked in ``requirements-oracle.lock``) and verifies that every
non-whitespace character receives the same code-vs-non-code classification whenever both the
hand-written lexer and the reference grammar complete without syntax or lexical ambiguity.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from bisect import bisect_right
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

from shadowscan.connectors.code.source_lexer import _merged_spans
from shadowscan.connectors.code.source_ranges import noncode_ranges
from shadowscan.signatures.matcher import language_for_path
from tools.evaluation.evaluate import DEFAULT_CORPUS, load_corpus

ROOT: Final = Path(__file__).resolve().parents[1]

INSTALL_HINT: Final = (
    "tree-sitter oracle packages are not installed. Install the hash-locked oracle toolchain:\n"
    "  python -m pip install --require-hashes --only-binary=:all: "
    "-r requirements.lock -r requirements-oracle.lock"
)

EVALUATION_CORPORA: Final[tuple[str, ...]] = (
    "corpus.json",
    "public_corpus.json",
    "realistic_corpus.json",
    "independent_corpus.json",
    "review_corpus.json",
    "field_review_corpus.json",
    "attribution_corpus.json",
    "current_idioms_corpus.json",
    "benchmark_followup_corpus.json",
    "sab_holdout_corpus.json",
)

# Extension -> (jsx_enabled, tree-sitter grammar module, capsule attribute)
GRAMMAR_SPECS: Final[dict[str, tuple[bool, str, str]]] = {
    ".js": (True, "tree_sitter_javascript", "language"),
    ".mjs": (False, "tree_sitter_javascript", "language"),
    ".cjs": (False, "tree_sitter_javascript", "language"),
    ".jsx": (True, "tree_sitter_javascript", "language"),
    ".ts": (False, "tree_sitter_typescript", "language_typescript"),
    ".mts": (False, "tree_sitter_typescript", "language_typescript"),
    ".cts": (False, "tree_sitter_typescript", "language_typescript"),
    ".tsx": (True, "tree_sitter_typescript", "language_tsx"),
    ".go": (False, "tree_sitter_go", "language"),
    ".rs": (False, "tree_sitter_rust", "language"),
    ".java": (False, "tree_sitter_java", "language"),
    ".scala": (False, "tree_sitter_scala", "language"),
    ".cs": (False, "tree_sitter_c_sharp", "language"),
    ".rb": (False, "tree_sitter_ruby", "language"),
    ".php": (False, "tree_sitter_php", "language_php"),
}

_WHOLE_NONCODE_NODES: Final[frozenset[str]] = frozenset(
    {
        "block_comment",
        "char_literal",
        "character_literal",
        "comment",
        "hash_bang_line",
        "html_comment",
        "jsx_text",
        "line_comment",
        "raw_string_literal",
        "rune_literal",
        "shebang",
        "shebang_directive",
        "text",
        "verbatim_string_literal",
    }
)

_INTERPOLATED_CONTAINERS: Final[frozenset[str]] = frozenset(
    {
        "delimited_symbol",
        "heredoc_body",
        "interpreted_string_literal",
        "nowdoc_body",
        "regex",
        "string",
        "string_array",
        "string_literal",
        "subshell",
        "symbol_array",
        "template_string",
    }
)

BUILTIN_CASES: Final[tuple[tuple[str, str], ...]] = (
    (
        "builtin:js-hashbang-and-template.js",
        "#!/usr/bin/env node\nconst url = `https://api.example/${host + '/v1'}`;\nconst re = /a[/]b/gi;\n",
    ),
    (
        "builtin:tsx-elements-and-generics.tsx",
        'export const View = <T extends object>({ x }: { x: T }) => <div title="ok">hi {String(x)}</div>;\n',
    ),
    (
        "builtin:go-imports-and-raw.go",
        'package p\nimport (\n\t"fmt"\n\tf "os"\n)\nvar s = `raw "inert"` + "masked" + \'c\' // note\n',
    ),
    (
        "builtin:rust-lifetimes-raw-and-shebang.rs",
        "#!/usr/bin/env rust-script\n"
        "fn f<'a>(x: &'a str) -> char { let _ = br#\"inert\"#; /* /* n */ */ 'z' }\n",
    ),
    (
        "builtin:rust-inner-attribute.rs",
        '#![allow(dead_code)]\nfn main() { let s = r##"hello "# world"##; }\n',
    ),
    (
        "builtin:java-text-block.java",
        'class C { String s = """\n  inert "agent"\n  """; char c = \'x\'; }\n',
    ),
    (
        "builtin:scala-interpolators-and-quotes.scala",
        'object O {\n  val a = s"hi $name and ${x + 1} $$ok"\n  val b = raw"""line " end""""\n'
        '  val r = raw"quoted \\"inert\\" \\${x + 2} tail"\n  val c = \'a\'\n  val sym = \'symbol\n}\n',
    ),
    (
        "builtin:csharp-raw-multi-dollar.cs",
        '#!/usr/bin/env dotnet\nclass C {\n  string a = """raw ""quote"" text""";\n'
        '  string b = $$"""{"tool": "{{Create()}}"}""";\n  string c = @"verbatim ""ok""";\n}\n',
    ),
    (
        "builtin:ruby-percent-regex-and-heredoc.rb",
        "class C\n  def /(other) = other\nend\nif a =~ /don't # inert/i\n  w = %w[one two]\n"
        '  q = %q{#{inert}}\n  r = %r{a/b}i\n  s = "hi #{x + 1}"\n  sym = :/\n  g = $\'\n  ch = ?a\n'
        "  doc = <<~RUBY\n    inert text\n  RUBY\n"
        "  puts <<~CMD\n    inert command heredoc\n  CMD\nend\nputs /hello/\n",
    ),
    (
        "builtin:php-template-heredoc-and-curly.php",
        "banner <?php\n#[Attr('line1\nline2')]\nfunction f(): void {}\n"
        "$a = \"hi {$client->run()} $plain\";\n$b = <<<'NOW'\ninert\nNOW;\n// tail ?> after\n",
    ),
)


class _TSNode(Protocol):
    @property
    def type(self) -> str: ...

    @property
    def is_named(self) -> bool: ...

    @property
    def has_error(self) -> bool: ...

    @property
    def start_byte(self) -> int: ...

    @property
    def end_byte(self) -> int: ...

    @property
    def children(self) -> Sequence[_TSNode]: ...


class _TSTree(Protocol):
    @property
    def root_node(self) -> _TSNode: ...


class _TSParser(Protocol):
    def parse(self, source: bytes) -> _TSTree: ...


@dataclass(frozen=True)
class Discrepancy:
    """One character offset where ShadowScan and tree-sitter disagree on code vs non-code."""

    label: str
    extension: str
    offset: int
    line: int
    column: int
    shadowscan_masked: bool
    treesitter_masked: bool


@dataclass(frozen=True)
class OracleReport:
    """Aggregate summary of one differential lexer oracle run."""

    checked_samples: int
    compared_samples: int
    skipped_incomplete: int
    skipped_grammar_error: int
    discrepancies: tuple[Discrepancy, ...]


def load_parsers() -> dict[str, tuple[bool, Callable[[bytes], _TSTree]]] | None:
    """Load tree-sitter parsers for all 9 grammar families, or ``None`` if unavailable."""
    try:
        ts_mod = importlib.import_module("tree_sitter")
    except ModuleNotFoundError:
        return None
    parsers: dict[str, tuple[bool, Callable[[bytes], _TSTree]]] = {}
    cache: dict[tuple[str, str], Any] = {}
    for ext, (jsx, mod_name, fn_name) in GRAMMAR_SPECS.items():
        key = (mod_name, fn_name)
        if key not in cache:
            try:
                grammar_mod = importlib.import_module(mod_name)
            except ModuleNotFoundError:
                return None
            capsule = getattr(grammar_mod, fn_name)()
            cache[key] = ts_mod.Language(capsule)
        parser: _TSParser = ts_mod.Parser(cache[key])
        parsers[ext] = (jsx, parser.parse)
    return parsers


def _byte_to_char_offsets(text: str) -> dict[int, int]:
    byte_pos = 0
    mapping = {0: 0}
    for char_pos, ch in enumerate(text):
        byte_pos += len(ch.encode("utf-8"))
        mapping[byte_pos] = char_pos + 1
    return mapping


def _subtract_spans(base: list[tuple[int, int]], holes: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    current = base
    for hole_start, hole_end in holes:
        if hole_end <= hole_start:
            continue
        updated: list[tuple[int, int]] = []
        for start, end in current:
            if hole_end <= start or hole_start >= end:
                updated.append((start, end))
            else:
                if start < hole_start:
                    updated.append((start, hole_start))
                if hole_end < end:
                    updated.append((hole_end, end))
        current = updated
    return current


class _TreeSitterExtractor:
    """Extracts ShadowScan-equivalent non-code character spans from a tree-sitter CST."""

    def __init__(self, text: str, raw: bytes, ext: str) -> None:
        self.text = text
        self.raw = raw
        self.ext = ext
        self.b2c = _byte_to_char_offsets(text)

    def _span(self, node: _TSNode) -> tuple[int, int]:
        return (self.b2c[node.start_byte], self.b2c[node.end_byte])

    def extract(self, root: _TSNode) -> list[tuple[int, int]]:
        return _merged_spans(self._visit(root, in_go_import=False))

    def _visit_jsx_tag(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        holes: list[tuple[int, int]] = []
        inner: list[tuple[int, int]] = []
        for child in node.children:
            candidates = child.children if child.type == "jsx_attribute" else (child,)
            for sub in candidates:
                if sub.type == "jsx_expression":
                    start, end = self._span(sub)
                    holes.append((start + 1, end - 1))
                    for expr in sub.children:
                        inner.extend(self._visit(expr, in_go_import))
        return _subtract_spans([self._span(node)], holes) + inner

    def _visit_jsx_container(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        for child in node.children:
            if not child.is_named and child.type in {"<", "</", ">"}:
                spans.append(self._span(child))
            elif child.type == "jsx_expression":
                start, end = self._span(child)
                spans.extend(((start, start + 1), (end - 1, end)))
                for sub in child.children:
                    spans.extend(self._visit(sub, in_go_import))
            else:
                spans.extend(self._visit(child, in_go_import))
        return spans

    def _visit_scala_interpolated(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        interp_str = next((c for c in node.children if c.type == "interpolated_string"), None)
        if interp_str is None:
            return []
        holes: list[tuple[int, int]] = []
        inner: list[tuple[int, int]] = []
        for child in interp_str.children:
            if child.type == "interpolation":
                raw_slice = self.raw[child.start_byte : child.end_byte]
                start, end = self._span(child)
                hole_start = start + (2 if raw_slice.startswith(b"${") else 1)
                hole_end = end - (1 if raw_slice.startswith(b"${") and raw_slice.endswith(b"}") else 0)
                holes.append((hole_start, hole_end))
                for sub in child.children:
                    inner.extend(self._visit(sub, in_go_import))
        return _subtract_spans([self._span(node)], holes) + inner

    def _visit_csharp_interpolated(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        holes: list[tuple[int, int]] = []
        inner: list[tuple[int, int]] = []
        for child in node.children:
            if child.type == "interpolation":
                braces = [c for c in child.children if c.type == "interpolation_brace"]
                if len(braces) >= 2:
                    holes.append((self.b2c[braces[0].end_byte], self.b2c[braces[-1].start_byte]))
                else:
                    start, end = self._span(child)
                    holes.append((start + 1, end - 1))
                for sub in child.children:
                    inner.extend(self._visit(sub, in_go_import))
        return _subtract_spans([self._span(node)], holes) + inner

    def _visit_php_encapsed(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        holes: list[tuple[int, int]] = []
        inner: list[tuple[int, int]] = []
        children = list(node.children)
        idx = 0
        while idx < len(children):
            child = children[idx]
            if not child.is_named and child.type == "{":
                close_idx = next(
                    (
                        j
                        for j in range(idx + 1, len(children))
                        if not children[j].is_named and children[j].type == "}"
                    ),
                    -1,
                )
                if close_idx > idx and self.raw[child.end_byte : children[close_idx].start_byte].startswith(
                    b"$"
                ):
                    holes.append((self.b2c[child.end_byte] + 1, self.b2c[children[close_idx].start_byte]))
                    for sub in children[idx + 1 : close_idx]:
                        inner.extend(self._visit(sub, in_go_import))
                    idx = close_idx + 1
                    continue
            idx += 1
        return _subtract_spans([self._span(node)], holes) + inner

    def _visit_php_heredoc(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        body = next((c for c in node.children if c.type in {"heredoc_body", "nowdoc_body"}), None)
        end_node = next((c for c in node.children if c.type == "heredoc_end"), None)
        if body is None or end_node is None:
            return [self._span(node)]
        return [(self.b2c[body.start_byte], self.b2c[end_node.end_byte])]

    def _visit_interpolated_container(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        if self.ext == ".go" and in_go_import and "string" in node.type:
            return []
        holes: list[tuple[int, int]] = []
        inner: list[tuple[int, int]] = []
        for child in node.children:
            if child.type in {"template_substitution", "interpolation"}:
                start, end = self._span(child)
                holes.append((start + 2, end - 1))
                for sub in child.children:
                    inner.extend(self._visit(sub, in_go_import))
        return _subtract_spans([self._span(node)], holes) + inner

    def _visit_php_special(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]] | None:
        ntype = node.type
        if ntype == "php_tag":
            start = self.b2c[node.start_byte]
            return [(start, min(len(self.text), start + 2))]
        if ntype in {"php_end_tag", "?>"}:
            return [self._span(node)]
        if not node.is_named:
            return []
        if ntype == "encapsed_string":
            return self._visit_php_encapsed(node, in_go_import)
        if ntype in {"heredoc", "nowdoc"}:
            return self._visit_php_heredoc(node, in_go_import)
        return None

    def _visit(self, node: _TSNode, in_go_import: bool) -> list[tuple[int, int]]:
        ntype = node.type
        if self.ext == ".php":
            php_spans = self._visit_php_special(node, in_go_import)
            if php_spans is not None:
                return php_spans
        if not node.is_named:
            return []
        if self.ext == ".go" and ntype in {"import_declaration", "import_spec", "import_spec_list"}:
            in_go_import = True
        if ntype in {"jsx_opening_element", "jsx_closing_element", "jsx_self_closing_element"}:
            return self._visit_jsx_tag(node, in_go_import)
        if ntype in {"jsx_element", "jsx_fragment"}:
            return self._visit_jsx_container(node, in_go_import)
        if ntype in _WHOLE_NONCODE_NODES:
            if self.ext == ".go" and in_go_import and "string" in ntype:
                return []
            return [self._span(node)]
        if ntype == "interpolated_string_expression":
            if self.ext == ".scala":
                return self._visit_scala_interpolated(node, in_go_import)
            if self.ext == ".cs":
                return self._visit_csharp_interpolated(node, in_go_import)
        if ntype in _INTERPOLATED_CONTAINERS:
            return self._visit_interpolated_container(node, in_go_import)
        out: list[tuple[int, int]] = []
        for child in node.children:
            out.extend(self._visit(child, in_go_import))
        return out


def _is_masked(spans: Sequence[tuple[int, int]], starts: Sequence[int], offset: int) -> bool:
    idx = bisect_right(starts, offset) - 1
    return idx >= 0 and offset < spans[idx][1]


def _line_and_column(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl < 0 else offset - last_nl
    return line, col


def first_nonwhitespace_discrepancy(
    label: str,
    extension: str,
    text: str,
    shadowscan_spans: Sequence[tuple[int, int]],
    treesitter_spans: Sequence[tuple[int, int]],
) -> Discrepancy | None:
    """Return the first non-whitespace offset where ``shadowscan_spans`` and ``treesitter_spans`` differ."""
    ss_merged = _merged_spans(list(shadowscan_spans))
    ts_merged = _merged_spans(list(treesitter_spans))
    if ss_merged == ts_merged:
        return None
    ss_starts = [s for s, _ in ss_merged]
    ts_starts = [s for s, _ in ts_merged]
    for offset, ch in enumerate(text):
        if ch.isspace():
            continue
        ss_flag = _is_masked(ss_merged, ss_starts, offset)
        ts_flag = _is_masked(ts_merged, ts_starts, offset)
        if ss_flag != ts_flag:
            line, col = _line_and_column(text, offset)
            return Discrepancy(
                label=label,
                extension=extension,
                offset=offset,
                line=line,
                column=col,
                shadowscan_masked=ss_flag,
                treesitter_masked=ts_flag,
            )
    return None


def _iter_default_samples() -> Iterable[tuple[str, str, str]]:
    yield from ((label, Path(label).suffix.lower(), source) for label, source in BUILTIN_CASES)
    for corpus_name in EVALUATION_CORPORA:
        corpus_path = DEFAULT_CORPUS.with_name(corpus_name)
        _, cases, _ = load_corpus(corpus_path)
        for case in cases:
            for rel_path, content in case.files.items():
                ext = Path(rel_path).suffix.lower()
                if ext in GRAMMAR_SPECS:
                    yield (f"{corpus_name}:{case.id}:{rel_path}", ext, content)
    fixtures_root = ROOT / "tests" / "fixtures"
    if fixtures_root.is_dir():
        for path in sorted(fixtures_root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            ext = path.suffix.lower()
            if ext in GRAMMAR_SPECS:
                yield (
                    str(path.relative_to(ROOT)),
                    ext,
                    path.read_text(encoding="utf-8", errors="replace"),
                )


def _iter_path_samples(paths: Sequence[Path]) -> Iterable[tuple[str, str, str]]:
    for target in paths:
        if target.is_symlink():
            continue
        if target.is_file():
            ext = target.suffix.lower()
            if ext in GRAMMAR_SPECS:
                yield (str(target), ext, target.read_text(encoding="utf-8", errors="replace"))
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if child.is_symlink() or not child.is_file():
                    continue
                ext = child.suffix.lower()
                if ext in GRAMMAR_SPECS:
                    yield (str(child), ext, child.read_text(encoding="utf-8", errors="replace"))


def run_oracle(
    samples: Iterable[tuple[str, str, str]],
    parsers: dict[str, tuple[bool, Callable[[bytes], _TSTree]]],
    *,
    lexer_fn: Callable[..., tuple[list[tuple[int, int]], bool]] = noncode_ranges,
) -> OracleReport:
    """Compare ``lexer_fn`` against tree-sitter across ``(label, ext, source)`` samples."""
    checked = 0
    compared = 0
    skipped_inc = 0
    skipped_err = 0
    discrepancies: list[Discrepancy] = []
    for label, ext, source in samples:
        if ext not in parsers:
            continue
        checked += 1
        jsx, parse_fn = parsers[ext]
        language = language_for_path(f"sample{ext}")
        ss_spans, incomplete = lexer_fn(source, language, ext, jsx=jsx)
        if incomplete:
            skipped_inc += 1
            continue
        raw = source.encode("utf-8")
        tree = parse_fn(raw)
        if tree.root_node.has_error:
            skipped_err += 1
            continue
        compared += 1
        ts_spans = _TreeSitterExtractor(source, raw, ext).extract(tree.root_node)
        diff = first_nonwhitespace_discrepancy(label, ext, source, ss_spans, ts_spans)
        if diff is not None:
            discrepancies.append(diff)
    return OracleReport(
        checked_samples=checked,
        compared_samples=compared,
        skipped_incomplete=skipped_inc,
        skipped_grammar_error=skipped_err,
        discrepancies=tuple(discrepancies),
    )


def main(argv: Sequence[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m tools.lexer_oracle",
        description="Differential lexer oracle against tree-sitter reference grammars (ADR-004 Option C).",
    )
    arg_parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Optional source files or directories to check instead of the bundled corpora and fixtures.",
    )
    arg_parser.add_argument(
        "--require-tree-sitter",
        action="store_true",
        help="Require parser packages and a comparison. Bundled samples must all compare.",
    )
    arg_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON summary.",
    )
    args = arg_parser.parse_args(argv)
    parsers = load_parsers()
    if parsers is None:
        if args.require_tree_sitter:
            print(INSTALL_HINT, file=sys.stderr)
            return 2
        if args.as_json:
            print(json.dumps({"status": "skipped", "reason": "tree_sitter_not_installed"}))
        else:
            print("lexer-oracle: skipped (tree-sitter packages not installed)")
        return 0

    samples = _iter_path_samples(args.paths) if args.paths else _iter_default_samples()
    report = run_oracle(samples, parsers)
    # CI runs the bundled corpus. A skipped case must not hide a loss of coverage.
    # Explicit files may contain syntax the reference grammar does not implement.
    missing_coverage = args.require_tree_sitter and (
        report.compared_samples == 0 or (not args.paths and report.compared_samples != report.checked_samples)
    )
    failed = bool(report.discrepancies) or missing_coverage
    if args.as_json:
        payload = {
            "status": "failed" if failed else "ok",
            "checked_samples": report.checked_samples,
            "compared_samples": report.compared_samples,
            "skipped_incomplete": report.skipped_incomplete,
            "skipped_grammar_error": report.skipped_grammar_error,
            "discrepancies": [
                {
                    "label": d.label,
                    "extension": d.extension,
                    "offset": d.offset,
                    "line": d.line,
                    "column": d.column,
                    "shadowscan_masked": d.shadowscan_masked,
                    "treesitter_masked": d.treesitter_masked,
                }
                for d in report.discrepancies
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"lexer-oracle: checked={report.checked_samples} compared={report.compared_samples} "
            f"skipped_incomplete={report.skipped_incomplete} "
            f"skipped_grammar_error={report.skipped_grammar_error} "
            f"discrepancies={len(report.discrepancies)}"
        )
        for d in report.discrepancies:
            print(
                f"  DISCREPANCY {d.label}:{d.line}:{d.column} ({d.extension} offset {d.offset}): "
                f"shadowscan_masked={d.shadowscan_masked} treesitter_masked={d.treesitter_masked}",
                file=sys.stderr,
            )
        if missing_coverage:
            print("lexer-oracle: required comparison coverage is incomplete", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
