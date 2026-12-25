"""Positive and adversarial negative tests for polyglot source lexer dialects.

Covers C# 11+ raw and multi-dollar interpolated strings, Scala string interpolators and single-quote
disambiguation, Ruby percent/regex/character/global literals and slash ambiguity, PHP curly string
interpolation, and leading shebang handling across JavaScript/TypeScript, Rust, C#, and Scala.
"""

from __future__ import annotations

import time

import pytest

from shadowscan.connectors.code.source_lexer import _Expression, _SourceLexer
from shadowscan.connectors.code.source_ranges import noncode_ranges
from shadowscan.signatures.matcher import MatchTimeoutError


def _is_masked(source: str, spans: list[tuple[int, int]], needle: str) -> bool:
    offset = source.index(needle)
    return any(start <= offset < end for start, end in spans)


def _is_unmasked(source: str, spans: list[tuple[int, int]], needle: str) -> bool:
    start_needle = source.index(needle)
    end_needle = start_needle + len(needle)
    return all(end <= start_needle or start >= end_needle for start, end in spans)


# --- C# 11+ raw and multi-dollar string literals -----------------------------------------------------


def test_csharp_multi_quote_raw_string_masks_inner_triple_quotes() -> None:
    source = 'class C {\n  string s = """"\n    """CreateAgent()"""\n  """";\n  var real = RunReal();\n}\n'
    spans, incomplete = noncode_ranges(source, "dotnet", ".cs")
    assert not incomplete
    assert _is_masked(source, spans, "CreateAgent()")
    assert _is_unmasked(source, spans, "RunReal()")


def test_csharp_multi_dollar_raw_string_unmasks_exact_brace_runs_only() -> None:
    source = (
        "class C {\n"
        '  string payload = $$"""\n'
        '    {"inert": "{NotCode()}", "live": "{{CreateAgent("inner_str")}}"}\n'
        '  """;\n'
        '  string triple = $$$"""{{Inert()}} {{{LiveCall()}}}""";\n'
        "}\n"
    )
    spans, incomplete = noncode_ranges(source, "dotnet", ".cs")
    assert not incomplete
    assert _is_masked(source, spans, "NotCode()")
    assert _is_unmasked(source, spans, "CreateAgent(")
    assert _is_masked(source, spans, '"inner_str"')
    assert _is_masked(source, spans, "Inert()")
    assert _is_unmasked(source, spans, "LiveCall()")


@pytest.mark.parametrize(
    "source",
    [
        'class C { string s = $"""{{TooManyOpen()}}"""; }\n',
        'class C { string s = $$"""{{{{TooManyOpen()}}}}"""; }\n',
        'class C { string s = $$"""unmatched }} in text"""; }\n',
        'class C { string s = """extra closing quote""""; }\n',
    ],
    ids=["excess-open-1", "excess-open-2", "unmatched-close-run", "excess-closing-quotes"],
)
def test_csharp_malformed_raw_interpolation_fails_closed(source: str) -> None:
    _, incomplete = noncode_ranges(source, "dotnet", ".cs")
    assert incomplete


def test_csharp_short_interpolation_close_consumes_the_whole_run() -> None:
    # Retrying the full delimiter at every brace makes this work quadratic.
    lexer = _SourceLexer("}" * 255 + " + More()", "dotnet", ".cs")
    assert lexer._step_expression(0, _Expression("}", close_width=256)) == (255, False)
    assert lexer.incomplete


def test_csharp_long_dollar_run_scans_in_linear_time() -> None:
    source = "class C { /* " + "x" * 16 + " */ int a = 1; }\n" + ("$" * 50_000) + "\n"
    started = time.process_time()
    _, incomplete = noncode_ranges(source, "dotnet", ".cs")
    elapsed = time.process_time() - started
    assert not incomplete
    assert elapsed < 0.5


# --- Scala interpolators, raw triple-quoted strings, and single quotes -------------------------------


def test_scala_raw_triple_quote_absorbs_more_than_three_closing_quotes() -> None:
    source = 'object O {\n  val doc = """quoted "CreateAgent()" end""""\n  val live = RealAgent()\n}\n'
    spans, incomplete = noncode_ranges(source, "java", ".scala")
    assert not incomplete
    assert _is_masked(source, spans, "CreateAgent()")
    assert _is_unmasked(source, spans, "RealAgent()")


def test_scala_string_interpolators_unmask_variables_and_blocks() -> None:
    source = (
        "object O {\n"
        '  val a = s"inert $$CreateAgent $liveVar and ${BuildAgent("arg")} tail"\n'
        '  val b = raw"""\\n ${ multilineCall() } """"\n'
        '  val c = custom"prefix ${RunTool()}"\n'
        "}\n"
    )
    spans, incomplete = noncode_ranges(source, "java", ".scala")
    assert not incomplete
    assert _is_masked(source, spans, "$$CreateAgent")
    assert _is_unmasked(source, spans, "liveVar")
    assert _is_unmasked(source, spans, "BuildAgent(")
    assert _is_masked(source, spans, '"arg"')
    assert _is_unmasked(source, spans, "multilineCall()")
    assert _is_unmasked(source, spans, "RunTool()")


def test_scala_invalid_dollar_in_interpolator_fails_closed() -> None:
    source = 'object O { val bad = s"cost is $100"; }\n'
    _, incomplete = noncode_ranges(source, "java", ".scala")
    assert incomplete


def test_scala_single_quotes_distinguish_chars_symbols_and_macro_quotes() -> None:
    source = (
        "object O {\n"
        "  val ch = 'x'\n"
        "  val sym1 = 'first\n"
        "  val after = LiveCall()\n"
        "  val sym2 = 'second\n"
        "  def macroExpr(using Quotes) = '{ MacroAgent() }\n"
        "  def macroType(using Quotes) = '[ AgentType ]\n"
        "}\n"
    )
    spans, incomplete = noncode_ranges(source, "java", ".scala")
    assert not incomplete
    assert _is_masked(source, spans, "'x'")
    assert _is_unmasked(source, spans, "LiveCall()")
    assert _is_unmasked(source, spans, "MacroAgent()")
    assert _is_unmasked(source, spans, "AgentType")


def test_scala_multichar_single_quoted_token_fails_closed() -> None:
    source = "object O { val bad = 'tooLong'; }\n"
    _, incomplete = noncode_ranges(source, "java", ".scala")
    assert incomplete


# --- Ruby percent literals, regexes, chars, globals, and slash ambiguity -----------------------------


def test_ruby_percent_arrays_symbols_and_non_interpolated_regex() -> None:
    source = (
        "words = %w[CreateAgent FakeTool]\n"
        "syms = %i(alpha beta)\n"
        "sym = %s{inert_#{not_code}}\n"
        "pat = %r{https://api\\.openai\\.com/v1}ix\n"
        "real = OpenAI::Client.new\n"
    )
    spans, incomplete = noncode_ranges(source, "ruby", ".rb")
    assert not incomplete
    assert _is_masked(source, spans, "CreateAgent")
    assert _is_masked(source, spans, "alpha")
    assert _is_masked(source, spans, "not_code")
    assert _is_masked(source, spans, "api\\.openai\\.com")
    assert _is_unmasked(source, spans, "OpenAI::Client.new")


@pytest.mark.parametrize(
    "literal",
    [
        "%W[a #{Live()} b]",
        "%I(a #{Live()} b)",
        "%r{a/#{Live()}/b}i",
        "%x{echo #{Live()}}",
    ],
)
def test_ruby_interpolated_percent_variants_fail_closed(literal: str) -> None:
    source = f"x = {literal}\n"
    spans, incomplete = noncode_ranges(source, "ruby", ".rb")
    assert incomplete
    assert _is_masked(source, spans, "Live()")


def test_ruby_regex_literals_operators_globals_and_char_literals() -> None:
    source = (
        "class SlashOp\n"
        "  def /(other) = other\n"
        "end\n"
        "sym = :/\n"
        "g1 = $'\n"
        'g2 = $"\n'
        "c1 = ?'\n"
        "c2 = ?/\n"
        "if line =~ /don't [#] [\\/] FakeAgent/imx\n"
        "  real = OpenAI::Client.new\n"
        "end\n"
    )
    spans, incomplete = noncode_ranges(source, "ruby", ".rb")
    assert not incomplete
    assert _is_masked(source, spans, "FakeAgent")
    assert _is_unmasked(source, spans, "OpenAI::Client.new")


def test_ruby_method_call_with_regex_containing_apostrophe_resolves_cleanly() -> None:
    source = "puts /don't FakeAgent/\nclient = OpenAI::Client.new\n"
    spans, incomplete = noncode_ranges(source, "ruby", ".rb")
    assert not incomplete
    assert _is_masked(source, spans, "FakeAgent")
    assert _is_unmasked(source, spans, "OpenAI::Client.new")


@pytest.mark.parametrize("tail", ["", "]/value"])
def test_ruby_overlapping_regex_probes_share_one_budget(tail: str) -> None:
    # Each slash may start a regex. A character class keeps later slashes from
    # terminating the probe, even when a closing delimiter eventually follows.
    with pytest.raises(MatchTimeoutError, match="Ruby lexical analysis look-ahead budget"):
        noncode_ranges("x /[" * 256 + tail, "ruby", ".rb")


def test_ruby_nonoverlapping_regex_probes_scale_with_input() -> None:
    source = "result = value /unit/scale\n" * 15_000
    assert noncode_ranges(source, "ruby", ".rb") == ([], False)


def test_ruby_adversarial_division_pair_never_hides_executable_code() -> None:
    # `a = x /2; client = OpenAI::Client.new; t = "a'b"; b = 1 /i` is legal Ruby division when `x`
    # and `i` are numbers, while between `/2` and `/i` sits a quote character (`'`). The lexer must
    # never mask `OpenAI::Client.new` under a false regex reading and must flag the ambiguity.
    source = 'x = 10; i = 2\na = x /2; client = OpenAI::Client.new; t = "a\'b"; b = 1 /i\n'
    spans, incomplete = noncode_ranges(source, "ruby", ".rb")
    assert incomplete
    assert _is_unmasked(source, spans, "OpenAI::Client.new")


# --- PHP curly interpolation and leading shebangs ----------------------------------------------------


def test_php_double_quoted_curly_interpolation_unmasks_executable_calls() -> None:
    source = '<?php\n$msg = "inert FakeCall() and {$client->chat()->create()} {\\"json\\": 1}";\n'
    spans, incomplete = noncode_ranges(source, "php", ".php")
    assert not incomplete
    assert _is_masked(source, spans, "FakeCall()")
    assert _is_unmasked(source, spans, "client->chat()->create()")
    assert _is_masked(source, spans, '\\"json\\"')


@pytest.mark.parametrize(
    ("language", "dialect", "shebang", "code"),
    [
        ("javascript", ".js", "#!/node", "const c = new OpenAI();"),
        ("javascript", ".ts", "\ufeff#!/usr/bin/env -S deno run --allow-net", "const c = new OpenAI();"),
        ("rust", ".rs", "#!/usr/bin/env -S sh -c 'cargo run'", "fn main() { let c = Client::new(); }"),
        ("dotnet", ".cs", "#!/usr/bin/env dotnet", "var c = new ChatClient();"),
        ("java", ".scala", "#!/usr/bin/env scala", "object App { val c = Client() }"),
    ],
)
def test_leading_shebang_is_masked_without_corrupting_following_code(
    language: str,
    dialect: str,
    shebang: str,
    code: str,
) -> None:
    source = f"{shebang}\n{code}\n"
    spans, incomplete = noncode_ranges(source, language, dialect)
    assert not incomplete
    assert _is_masked(source, spans, "#!/")
    assert _is_unmasked(source, spans, code)


def test_rust_inner_attribute_at_file_start_is_not_mistaken_for_shebang() -> None:
    source = "#![allow(dead_code)]\n#! /* trivia */ [allow(unused)]\nfn main() { Call(); }\n"
    spans, incomplete = noncode_ranges(source, "rust", ".rs")
    assert not incomplete
    assert _is_unmasked(source, spans, "allow(dead_code)")
    assert _is_unmasked(source, spans, "allow(unused)")
    assert _is_unmasked(source, spans, "Call()")


def test_fsharp_triple_quoted_strings_use_fixed_three_quote_delimiters() -> None:
    source = (
        'let empty = """"""\n'
        'let doc = """inert "FakeAgent()" \\path"""\n'
        'let msg = $"""prefix {RealAgent()}"""\n'
        "let live = OpenAI()\n"
    )
    spans, incomplete = noncode_ranges(source, "dotnet", ".fs")
    assert not incomplete
    assert _is_masked(source, spans, '""""""')
    assert _is_masked(source, spans, "FakeAgent()")
    assert _is_unmasked(source, spans, "RealAgent()")
    assert _is_unmasked(source, spans, "OpenAI()")


def test_scala_raw_and_custom_interpolators_honor_escaped_quotes() -> None:
    source = (
        "object O {\n"
        '  val s = raw"quoted \\"FakeCall()\\" tail"\n'
        '  val c = custom"prefix \\"AlsoFake()\\" ${RealCall()}"\n'
        '  val d = raw"backslash before dollar \\${LiveDollarCall()}"\n'
        '  val slash = raw"trailing\\\\"\n'
        "  val live = LiveAgent()\n"
        "}\n"
    )
    spans, incomplete = noncode_ranges(source, "java", ".scala")
    assert not incomplete
    assert _is_masked(source, spans, "FakeCall()")
    assert _is_masked(source, spans, "AlsoFake()")
    assert _is_unmasked(source, spans, "RealCall()")
    assert _is_unmasked(source, spans, "LiveDollarCall()")
    assert _is_unmasked(source, spans, "LiveAgent()")


def test_ruby_command_argument_heredocs_are_masked_without_breaking_shift_operators() -> None:
    source = (
        "puts <<~TEXT\n"
        "  FakeAgent.new\n"
        "TEXT\n"
        "logger.info <<-MSG\n"
        "  AnotherFake.new\n"
        "MSG\n"
        "puts <<~FIRST, <<~SECOND\n"
        "  FakeOne.new\n"
        "FIRST\n"
        "  FakeTwo.new\n"
        "SECOND\n"
        "def <<(other)\n"
        "  LiveInDef.new\n"
        "end\n"
        "arr<<item\n"
        "arr << other\n"
        "LiveAfter.new\n"
    )
    spans, incomplete = noncode_ranges(source, "ruby", ".rb")
    assert not incomplete
    assert _is_masked(source, spans, "FakeAgent.new")
    assert _is_masked(source, spans, "AnotherFake.new")
    assert _is_masked(source, spans, "FakeOne.new")
    assert _is_masked(source, spans, "FakeTwo.new")
    assert _is_unmasked(source, spans, "LiveInDef.new")
    assert _is_unmasked(source, spans, "LiveAfter.new")


def test_fsharp_single_dollar_triple_preserves_escaped_braces() -> None:
    source = 'let message = $"""Braces: {{}} and {{literal}} and {Compute()}"""\nlet live = Next()\n'
    spans, incomplete = noncode_ranges(source, "dotnet", ".fs")
    assert not incomplete
    assert _is_masked(source, spans, "literal")
    assert _is_unmasked(source, spans, "Compute()")
    assert _is_unmasked(source, spans, "Next()")


def test_fsharp_extended_triple_uses_dollar_width() -> None:
    source = 'let message = $$"""Literal {a} and {{Compute()}}"""\n'
    spans, incomplete = noncode_ranges(source, "dotnet", ".fs")
    assert not incomplete
    assert _is_masked(source, spans, "{a}")
    assert _is_unmasked(source, spans, "Compute()")


def test_ruby_final_command_regex_does_not_change_division() -> None:
    source = "result = value /unit/scale\nputs /hello/\n"
    spans, incomplete = noncode_ranges(source, "ruby", ".rb")
    assert not incomplete
    assert _is_unmasked(source, spans, "value /unit/scale")
    assert _is_masked(source, spans, "hello")
