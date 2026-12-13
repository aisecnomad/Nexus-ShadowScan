"""Credential judging, label-slug disambiguation, and fallback-literal extraction for signature matching."""

from __future__ import annotations

import hashlib
import math
import os
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from typing import TYPE_CHECKING, Any, NamedTuple

from shadowscan.signatures.loader import Signal, Signature
from shadowscan.utils.placeholders import possessive_phrase
from shadowscan.utils.redaction_rules import (
    environment_read_name,
    opaque_key,
    password_literal,
    pasted_key_name,
)

if TYPE_CHECKING:
    from shadowscan.signatures.matcher import Match

GENERIC_CREDENTIAL = "heuristic.inline-credential"
UNATTRIBUTED_KEY = "heuristic.unattributed-api-key"
# Credential matches kept per secret signal and text. A text with more
# credentials of one format than this is reported with the quota's worth of
# evidence and a disclosure that the count is a lower bound (``match_secrets``).
MAX_SECRETS_PER_SIGNAL = 5
# An unattributed sk- value shorter than this after the prefix must look random.
_SHORT_KEY_BODY = 32
_VALUE_END = frozenset("\"',;")


def _assigned_value(value: str) -> str:
    """The value of a ``NAME = value`` or ``NAME: value`` match, or the whole text when it is no assignment.

    Plain string scanning, so the cost stays linear in the match length.
    """
    positions = [i for i in (value.find("="), value.find(":")) if i >= 0]
    if not positions:
        return value
    rest = value[min(positions) + 1 :].lstrip(" \t").lstrip("\"'")
    for i, char in enumerate(rest):
        if char in _VALUE_END or char.isspace():
            return rest[:i]
    return rest


# A value that names something instead of holding it: a member chain
# ('process.env.OPENAI_API_KEY', 'self.cleaned_data', 'config.fireCrawlApiKey',
# 'hasher.encode') or a single identifier. The generic pattern's value class
# admits '.' and '_', so these passed as long, diverse credentials.
_IDENTIFIER_CHAIN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
# A lower-case letter followed by a capital: the word boundary of camelCase.
_CASE_BOUNDARY = re.compile(r"[a-z][A-Z]")
# The words of a name: 'fireCrawlApiKey' is fire, Crawl, Api, Key; 'ANTHROPIC_API_KEY'
# is ANTHROPIC, API, KEY.
_NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# Three or more letter words joined by '-' or '_': a label or a test value
# ('request-scoped-credential', 'fc-shared-env-must-not-be-used'), or a
# generated passphrase ('snout-fiber-thump-bloom-gravel'); see _label_slug.
_WORD_SLUG = re.compile(r"[A-Za-z]{2,}(?:[-_][A-Za-z]{2,}){2,}")
# Password managers also join words with '.', but a dotted string of words in
# source code or configuration names something: a package or an Android key
# ('net.openid.appauth.state', 'com.google.android.geo'), an i18n message
# ('forms.login.field.hint'), a namespace ('Microsoft.Identity.Client') or a
# member chain ('config.openai.apiKey'). Only a password's value outside
# source code (in an env or credential file, YAML, a compose file) is a dotted
# slug whose words are each lower case, Capitalized or upper case a passphrase
# ('snout.fiber.thump', 'Snout.Fiber.Thump'); see _high_entropy_credential.
_SLUG_WORD = r"(?:[a-z]{2,}|[A-Z][a-z]+|[A-Z]{2,})"
_DOTTED_SLUG = re.compile(_SLUG_WORD + r"(?:\." + _SLUG_WORD + r"){2,}")
_SLUG_SEPARATOR = re.compile(r"[-_.]")
# Words that make a word slug a label on their own, read with a plural '-s'
# or a past '-ed' taken off (``_label_strength``): credential, placeholder,
# development and filler words that passphrase word lists leave out
# ('request-scoped-credential', 'rotate-these-tokens', 'foo-bar-baz-qux-quux').
_LABEL_WORDS = frozenset(
    {
        # What the value stands for.
        "api",
        "auth",
        "credential",
        "env",
        "environment",
        "jwt",
        "passwd",
        "password",
        "pwd",
        "secret",
        "token",
        # Test values and placeholders.
        "demo",
        "dummy",
        "example",
        "fake",
        "fixture",
        "mock",
        "placeholder",
        "sample",
        "stub",
        "testing",
        # Development defaults ('local-development-only', 'insecure-default-for-dev').
        "development",
        "insecure",
        "localhost",
        "production",
        # Filler text ('foo-bar-baz-qux-quux', 'lorem-ipsum-dolor-sit-amet').
        "baz",
        "foo",
        "foobar",
        "ipsum",
        "quux",
        "qux",
    }
)
# Label vocabulary that is also an ordinary word of a passphrase word list, as
# are its plural and past forms ('passed', 'valued', 'keyed', 'tested', 'devs',
# 'locals'): a slug is a label by these only with another label word or with a
# function word ('unsafe-dev-only-default', 'this-should-be-changed'). The
# account and service words name what a credential belongs to
# ('pg-replica-sync-user', 'mq-broker-admin-user', 'ai-gateway-internal-route').
_COMMON_LABEL_WORDS = frozenset(
    {
        "admin",
        "change",
        "commit",
        "default",
        "dev",
        "internal",
        "invalid",
        "key",
        "local",
        "lorem",
        "pass",
        "prod",
        "replace",
        "scoped",
        "shared",
        "strong",
        "test",
        "unsafe",
        "user",
        "value",
        "your",
    }
)
# The account and quality words of that vocabulary are also what a person's
# password in an env or credential file is made of ('MyStrongPassword',
# 'InternalUserPassword', 'admin_user_strong_internal'), where a password
# names no account: there they label nothing ('commit' still makes an
# instruction, see ``_INSTRUCTION_WORDS``).
_ENV_PASSWORD_WORDS = frozenset({"admin", "commit", "internal", "strong", "user"})
_ENV_COMMON_LABEL_WORDS = _COMMON_LABEL_WORDS - _ENV_PASSWORD_WORDS
# Words that join a sentence, which generated passphrases leave out but labels
# written as instructions need ('dont-use-this-in-prod', 'change-me-please',
# 'must-be-set-at-runtime', 'not-configured-yet'). They are also most of a
# sentence a person picks as a passphrase ('fly-me-to-the-moon',
# 'my-dog-is-named-rex'), so they make an instruction only with an instruction
# word (``_INSTRUCTION_WORDS``) or a word of the label vocabulary, and only
# when every word of the slug is in the closed vocabulary (see ``_label_slug``).
_FUNCTION_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "at",
        "be",
        "before",
        "by",
        "do",
        "does",
        "dont",
        "for",
        "from",
        "here",
        "in",
        "is",
        "it",
        "me",
        "must",
        "my",
        "never",
        "no",
        "not",
        "now",
        "of",
        "on",
        "only",
        "or",
        "please",
        "should",
        "the",
        "these",
        "this",
        "to",
        "use",
        "via",
        "was",
        "were",
        "with",
        "yet",
    }
)
# The function words that qualify a label rather than build a sentence: a
# limit, a purpose, a negation or a modal ('local-development-only',
# 'insecure-default-for-dev', 'must-not-be-empty'). The others (pronouns,
# articles, prepositions, the copula: 'my', 'the', 'at', 'is') make a
# sentence, which in an env or credential file is the password in use unless
# it asks for something ('MyStrongPassword', 'my_secret_password').
_QUALIFIER_WORDS = frozenset({"before", "do", "does", "dont", "for", "must", "never", "no", "not", "only"})
_QUALIFIER_WORDS |= frozenset({"please", "should"})
# What an instruction asks of whoever deploys the value: the verbs, read with a
# plural, past or '-ing' ending taken off ('deploying', 'configured',
# 'overridden'), the words for a value not given yet ('must-not-be-empty') and
# the placeholder words. A sentence label needs one of them or a word of the
# label vocabulary.
_INSTRUCTION_WORDS = frozenset(
    {
        "blank",
        "change",
        "come",
        "commit",
        "configure",
        "define",
        "deploy",
        "dummy",
        "edit",
        "empty",
        "example",
        "fill",
        "generate",
        "inject",
        "insert",
        "missing",
        "override",
        "overridden",
        "overwrite",
        "placeholder",
        "provide",
        "regenerate",
        "replace",
        "required",
        "reset",
        "rotate",
        "set",
        "supply",
        "unset",
        "update",
        "use",
    }
)
# The other words an instruction is written with ('must-be-set-at-runtime',
# 'not-set-in-this-repo', 'must-come-from-vault', 'never-commit-real-ones',
# 'change-me-asap-please', 'change_me_to_a_strong_password'): with the function words, the
# instruction words, the label vocabulary and the words of the value's name
# they are the closed vocabulary a sentence label is written in. A slug with
# any other word is a sentence a person chose ('walk-on-the-wild-side').
_INSTRUCTION_CONTEXT_WORDS = frozenset(
    {
        "asap",
        "ci",
        "config",
        "configuration",
        "first",
        "later",
        "new",
        "one",
        "ones",
        "own",
        "real",
        "repo",
        "repository",
        "runtime",
        "startup",
        "strong",
        "time",
        "var",
        "variable",
        "vault",
        "xyz",
        "yourself",
    }
)


def _word_stems(word: str) -> set[str]:
    """Lower-case word with a plural, past or '-ing' ending taken off ('changed', 'setting', 'deploys')."""
    stems = {word, word[:-1] if word.endswith("s") else word}
    if word.endswith("ed"):
        stems.update((word[:-1], word[:-2]))  # 'changed' is change, 'tested' is test
    if word.endswith("ing") and len(word) > 5:
        stem = word[:-3]
        stems.update((stem, stem + "e", stem[:-1] if stem[-1] == stem[-2] else stem))
    return stems


def _instruction_word(word: str) -> bool:
    """Whether a lower-case word is an instruction word of ``_INSTRUCTION_WORDS``, in any of its forms."""
    return not _word_stems(word).isdisjoint(_INSTRUCTION_WORDS)


# Instruction verbs that a sentence a person picks as a password is made of as often as
# an instruction ('NowIsTheTimeToCome', 'ComeWithMeNowPlease'). In an env or credential
# file they ask something only beside a negation or modal ('must-come-from-vault',
# 'never-use-in-prod'), a word of the label vocabulary ('use-your-own') or of the
# variable's name.
_WEAK_INSTRUCTION_WORDS = frozenset({"come", "set", "use"})
_WEAK_INSTRUCTION_QUALIFIERS = _QUALIFIER_WORDS - {"please"}


def _env_instruction(words: list[str], name: set[str]) -> bool:
    """Whether an env or credential file's password ``words`` ask something (``_WEAK_INSTRUCTION_WORDS``)."""
    weak = False
    for word in words:
        stems = _word_stems(word)
        if not stems.isdisjoint(_INSTRUCTION_WORDS - _WEAK_INSTRUCTION_WORDS):
            return True
        weak = weak or not stems.isdisjoint(_WEAK_INSTRUCTION_WORDS)
    return weak and any(
        word in _WEAK_INSTRUCTION_QUALIFIERS or word in name or _label_word(word, env=True) for word in words
    )


def _instruction_vocabulary(word: str) -> bool:
    """Whether a lower-case word is a function, instruction or instruction-context word."""
    return word in _FUNCTION_WORDS or word in _INSTRUCTION_CONTEXT_WORDS or _instruction_word(word)


def _label_strength(word: str, *, env: bool = False) -> int:
    """How a lower-case slug word marks a label, read with a plural or past ending taken off.

    2: label vocabulary on its own (``_LABEL_WORDS``); 1: vocabulary that is
    also a common word (``_COMMON_LABEL_WORDS``, without
    ``_ENV_PASSWORD_WORDS`` in an env or credential file, ``env``); 0: neither.
    """
    stems = {word, word[:-1] if word.endswith("s") else word}
    if word.endswith("ed"):
        stems.update((word[:-1], word[:-2]))  # 'changed' is change, 'tested' is test
    if not stems.isdisjoint(_LABEL_WORDS):
        return 2
    return int(not stems.isdisjoint(_ENV_COMMON_LABEL_WORDS if env else _COMMON_LABEL_WORDS))


def _label_word(word: str, *, env: bool = False) -> bool:
    """Whether a lower-case word is label vocabulary of either kind (``_label_strength``)."""
    return _label_strength(word, env=env) > 0


_VALUE_QUOTES = "\"'"


def _assignment_parts(value: str) -> tuple[str, bool]:
    """The assigned value of a ``NAME = value`` match, and whether a quote opened it."""
    positions = [i for i in (value.find("="), value.find(":")) if i >= 0]
    if not positions:
        return value, False
    rest = value[min(positions) + 1 :].lstrip(" \t")
    return _assigned_value(value), rest[:1] in _VALUE_QUOTES


def _identifier_shaped(value: str) -> bool:
    """Whether ``value`` reads as a program name rather than random key material.

    Names are made of words: at least 60% of their letters fall in words of
    three letters or more ('os.environ', 'encode_md5_hash', 'SetUnusablePasswordMixin').
    Random keys split into one- and two-letter fragments ('eyJhbGciOiJIUzI1NiJ9':
    ey, Jhb, Gci, Oi, JI ...) and carry more digits.
    """
    letters = sum(char.isalpha() for char in value)
    if not letters or sum(char.isdigit() for char in value) * 3 > len(value):
        return False
    in_words = sum(len(word) for word in _NAME_WORD.findall(value) if word.isalpha() and len(word) >= 3)
    return in_words * 5 >= letters * 3


# What follows a member chain in code but never a literal in configuration: a
# call, a subscript, the end of a statement, the end of an argument or member.
_CODE_FOLLOWERS = frozenset("([;),}")
# Chains that are references wherever they are written.
_REFERENCE_ROOTS = ("process.env.", "import.meta.env.", "os.environ.", "self.", "this.")


def _reference_value(value: str, *, code: bool, follower: str = "") -> bool:
    """Whether a generic match assigns a reference to a credential rather than a literal.

    In source code (``code``) an unquoted value is an expression, so an
    identifier or a member chain names a variable ('self.api_key = api_key',
    'k = settings.OPENAI_API_KEY'). Elsewhere an unquoted value is a literal
    ('DB_PASSWORD=Summer.Vacation2024' in an env file), so only a member chain
    that code follows (``follower``, the text after the match, starts with '('
    after 'hasher.encode' or ';' after 'process.env.KEY' in a documentation
    snippet) or that starts from the environment or the instance is one. A
    quoted value is always a literal, and a random-looking value is never a
    name. Operands after a reference are read by ``_fallback_literal``. A
    match that assigns nothing (the bare ``AKIA...`` and ``ghp_...`` token
    patterns) is the token itself, never a name for one.
    """
    if "=" not in value and ":" not in value:
        return False
    candidate, quoted = _assignment_parts(value)
    if quoted or not _IDENTIFIER_CHAIN.fullmatch(candidate) or not _identifier_shaped(candidate):
        return False
    if code:
        return True
    return "." in candidate and (follower[:1] in _CODE_FOLLOWERS or candidate.startswith(_REFERENCE_ROOTS))


# How much of the text after a generic match is read for operands that follow it.
_FOLLOWER_CHARS = 512
# The text after a reference, read as tokens: each one is matched where the
# last one ended, so the read is linear in the follower. Blanks (any white
# space but a line end, such as U+00A0, U+2009, U+3000, '\f' and '\v', the
# zero-width space, word joiner and byte order mark that an editor or a paste
# leaves between tokens, and Python's backslash continuation), a line end, a
# comment, a string literal with its prefix ('f"..."', C#'s '$"..."') and
# Python's triple quotes on one line ('"""..."""'), a member access ('.trim',
# '?.trim', '?.' before a call), an operator, TypeScript's non-null '!', a
# word, a bracket, and any other single character.
_OPERAND_TOKEN = re.compile(
    r"(?P<blank>(?:[^\S\r\n]|[\u200b\u2060\ufeff]|\\(?:\r\n|\r|\n))++)"
    r"|(?P<newline>\r\n|\r|\n)"
    r"|(?P<comment>(?://|#)[^\r\n]*+|/\*(?:[^*]|\*(?!/))*+\*/)"
    r"|(?P<string>(?P<prefix>[rRbBuUfF]{1,2}|[@$])?(?P<quote>\"\"\"|'''|[\"'`])"
    r"(?P<body>(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n])*+)(?P=quote))"
    r"|(?P<member>\??\.[A-Za-z_$][\w$]*+|\?\.(?=[(\[]))"
    r"|(?P<operator>\|\||\?\?|\?:|&&|===?|!==?|[?:+])"
    r"|(?P<postfix>!)"
    r"|(?P<word>[A-Za-z_$][\w$]*+)"
    r"|(?P<open>[(\[{])|(?P<close>[)\]}])"
    r"|(?P<other>[\s\S])"
)
_CLOSERS = {"(": ")", "[": "]", "{": "}"}
# Operators whose next operand is the value when the reference is unset: a
# fallback ('||', '??', Kotlin's '?:', Python's 'or'), a ternary branch ('?',
# ':', Python's 'else') or a concatenation ('+').
_FALLBACK_OPERATORS = frozenset({"||", "??", "?:", "?", ":", "+", "or", "else"})
# Operators the value goes on past whose next operand is no fallback: a
# comparison, a conjunction, the condition of Python's 'a if c else b' and the
# type of a TypeScript cast ('process.env.X as string || "<key>"').
_OTHER_OPERATORS = frozenset({"&&", "==", "===", "!=", "!==", "and", "if", "as", "satisfies"})
# A fallback literal is one token of the generic value class, as an assigned
# value is: a sentence ('"OPENAI_API_KEY is not set"') is a message.
_FALLBACK_TOKEN = re.compile(r"[A-Za-z0-9_./+=-]{16,256}")
# What any such literal starts with: a quote and 16 characters of the class.
# A follower without one holds no fallback literal, and the operand reader,
# Python at several microseconds a token, is not run (``_fallback_literal``).
_FALLBACK_HINT = re.compile(r"[\"'`][A-Za-z0-9_./+=-]{16}")
# The last words of a name whose value a person chose, so that any literal the
# redactor withholds as its password is one (``_password_fallback``), and
# what such a literal starts with: a quote and six characters.
_PASSWORD_FALLBACK_NAMES = ("password", "passphrase", "secret")
_PASSWORD_HINT = re.compile(r"[\"'`][^\"'`\r\n]{6}")


class _OperandToken(NamedTuple):
    kind: str
    token: re.Match[str]
    # Whether blanks, a comment or a line end came before the token, how many
    # line ends, and whether a line between was empty: no token, no comment.
    spaced: bool
    lines: int
    gap: bool


def _operand_tokens(follower: str) -> Iterator[_OperandToken]:
    """The tokens of ``follower`` other than blanks, comments and line ends, which they annotate."""
    matcher_mod = sys.modules.get("shadowscan.signatures.matcher")
    operand_rx = getattr(matcher_mod, "_OPERAND_TOKEN", _OPERAND_TOKEN)
    position = 0
    spaced, lines, gap = False, 0, False
    # Whether the current line holds a token or a comment; the follower's
    # first line is the match's own.
    filled = True
    while position < len(follower):
        token = operand_rx.match(follower, position)
        if token is None:  # pragma: no cover - the last alternative matches any character
            return
        position = token.end()
        kind = token.lastgroup or "other"
        if kind == "blank":
            spaced = True
        elif kind == "comment":
            spaced = filled = True
        elif kind == "newline":
            spaced, lines, gap, filled = True, lines + 1, gap or not filled, False
        else:
            yield _OperandToken(kind, token, spaced, lines, gap)
            spaced, lines, gap, filled = False, 0, False, True


def _closed_group(tokens: Iterator[_OperandToken], opener: str) -> bool:
    """Read the tokens of a call, subscript or other bracketed group up to its closing bracket.

    False when the group does not close, or closes with the wrong bracket,
    within the follower.
    """
    expected = [_CLOSERS[opener]]
    for item in tokens:
        if item.kind == "open":
            expected.append(_CLOSERS[item.token.group()])
        elif item.kind == "close":
            if item.token.group() != expected.pop():
                return False
            if not expected:
                return True
    return False


# What a type argument list holds besides names, members ('System.String') and
# nested lists: separators, nullable and array marks, unions and intersections.
_TYPE_ARGUMENT_MARKS = frozenset({",", "?", "[", "]", "|", "&"})


def _type_arguments(tokens: Iterator[_OperandToken]) -> bool:
    """Read the type arguments of a generic call, after its '<', up to the matching '>'.

    'configService.get<string>("X") ?? "<key>"' (NestJS), C#'s
    'GetValue<string>("X")' and Kotlin's 'getProperty<String>("x")' read the
    same setting as the untyped call. False when anything but a type's names
    and marks comes first, or the list does not close within the follower.
    """
    depth = 1
    for item in tokens:
        text = item.token.group()
        if text in {"<", ">"}:
            depth += 1 if text == "<" else -1
            if not depth:
                return True
        elif item.kind not in {"word", "member"} and text not in _TYPE_ARGUMENT_MARKS:
            return False
    return False


def _operator(item: _OperandToken) -> str | None:
    """The operator a token is, or None: a symbol, or one of Python's word operators.

    Python's 'if' at the start of a line begins a statement, not the
    condition of a conditional expression.
    """
    text = item.token.group()
    if item.kind == "operator" or (item.kind == "word" and text in _FALLBACK_OPERATORS | _OTHER_OPERATORS):
        return None if text == "if" and item.lines else text
    return None


def _fallback_literal(value: str, follower: str) -> str | None:
    """The key-shaped literal that is a direct fallback operand after a reference, or None."""
    hint = _PASSWORD_HINT if _password_fallback_name(value) else _FALLBACK_HINT
    if hint.search(follower) is None:
        return None
    tokens = _operand_tokens(follower)
    operand = fallback = False
    # Parentheses opened where an operand belongs and not closed yet.
    grouping = 0
    # The name a call right after it calls: the reference's last word at first.
    callee = _assigned_value(value).rsplit(".", 1)[-1]
    for item in tokens:
        kind, token = item.kind, item.token
        if item.gap and not operand:
            return None
        if operand:
            if kind == "open" and token.group() == "(":
                grouping += 1  # '|| ("<key>")': the operand is inside
                continue
            if kind == "string" and fallback and _fallback_credential(value, token):
                return str(token["body"])
            if kind not in {"string", "word", "open"} or (
                kind == "open" and not _closed_group(tokens, token.group())
            ):
                return None
            operand, callee = False, token.group() if kind == "word" else ""
        elif kind == "close" and grouping and token.group() == ")":
            grouping -= 1
        elif (
            kind == "member"
            or (not item.spaced and kind in {"open", "postfix"})
            or (token.group() == "<" and callee)
        ):
            goes_on, literal, callee = _operand_suffix(value, item, tokens, callee)
            if literal is not None:
                return literal
            if not goes_on:
                return None
        else:
            operator = _operator(item)
            if operator is None:
                return None
            operand, fallback = True, operator in _FALLBACK_OPERATORS
    return None


# Calls that read a setting and take its default as an argument, by their
# callee's last word: the position of that argument ('GetValue<T>(key,
# default)', 'configService.get(key, default)', 'os.getenv("X", default)',
# 'System.getProperty("x", default)', 'dict.get("X", default)',
# 'requireNonNullElse(x, default)', 'ENV.fetch("X", default)', and
# Optional's '.orElse(default)').
_DEFAULT_READS = {
    "config": 1,
    "env": 1,
    "fetch": 1,
    "get": 1,
    "getenv": 1,
    "getordefault": 1,
    "getproperty": 1,
    "getstring": 1,
    "getvalue": 1,
    "getvalueordefault": 1,
    "requirenonnullelse": 1,
    "orelse": 0,
    "unwrap_or": 0,
    "unwrapor": 0,
}
# Keyword arguments that name a read's default ('fallback="<key>"', C#'s 'defaultValue: "<key>"').
_DEFAULT_KEYWORDS = frozenset({"default", "default_value", "defaultvalue", "defval", "fallback"})


def _operand_suffix(
    value: str, item: _OperandToken, tokens: Iterator[_OperandToken], callee: str
) -> tuple[bool, str | None, str]:
    """Read a member, call, subscript, type argument list or non-null mark on the operand before."""
    text = item.token.group()
    if item.kind == "member":
        return True, None, text.lstrip("?.")
    if text == "<":
        return _type_arguments(tokens), None, callee
    if item.kind != "open":
        return True, None, callee  # a non-null assertion
    position = _DEFAULT_READS.get(callee.lower()) if text == "(" else None
    if position is None:
        return _closed_group(tokens, text), None, ""
    closed, literal = _call_default(tokens, position)
    if closed and literal is not None and _fallback_credential(value, literal):
        return True, str(literal["body"]), ""
    return closed, None, ""


def _call_default(tokens: Iterator[_OperandToken], position: int) -> tuple[bool, re.Match[str] | None]:
    """Read a call's arguments after '(' up to ')': whether it closes, and its default."""
    expected = [")"]
    argument: list[_OperandToken] = []
    index = 0
    found: re.Match[str] | None = None
    for item in tokens:
        text = item.token.group()
        if item.kind == "close":
            if text != expected.pop():
                return False, None
            if not expected:
                return True, found or _default_argument(argument, positional=index == position)
        elif item.kind == "open":
            expected.append(_CLOSERS[text])
        elif text == "," and len(expected) == 1:
            found = found or _default_argument(argument, positional=index == position)
            argument, index = [], index + 1
            continue
        argument.append(item)
    return False, None


def _default_argument(argument: list[_OperandToken], *, positional: bool) -> re.Match[str] | None:
    """The string literal an argument gives as a read's default, or None (see ``_call_default``)."""
    if positional and len(argument) == 1 and argument[0].kind == "string":
        return argument[0].token
    if len(argument) == 3 and argument[0].kind == "word" and argument[2].kind == "string":
        keyword, joiner = argument[0].token.group().lower(), argument[1].token.group()
        if keyword in _DEFAULT_KEYWORDS and joiner in {"=", ":"}:
            return argument[2].token
    return None


def _fallback_credential(value: str, token: re.Match[str]) -> bool:
    """Whether a string literal after a fallback operator is a credential."""
    body = token["body"]
    if _interpolated_literal(token):
        return False
    if _password_fallback_name(value) and _environment_read(value):
        return _password_fallback(value, body)
    plain = _FALLBACK_TOKEN.fullmatch(body) is not None
    return plain and not _worded_literal(body) and _high_entropy_credential(value, literal=body)


# The words of a reference that read the process environment ('process.env.X',
# 'os.environ.get', 'os.getenv', 'ENV.fetch', "env('X')", 'GetEnvironmentVariable').
_ENVIRONMENT_WORDS = frozenset({"env", "environ", "getenv", "getenvironmentvariable", "environment"})


def _environment_read(value: str) -> bool:
    """Whether the reference a match assigns reads the process environment (``_ENVIRONMENT_WORDS``)."""
    return not _ENVIRONMENT_WORDS.isdisjoint(re.findall(r"[a-z]+", _assigned_value(value).lower()))


def _password_fallback_name(value: str) -> bool:
    """Whether a generic match assigns a password, passphrase or secret (``_PASSWORD_FALLBACK_NAMES``)."""
    return _assigned_name(value).lower().endswith(_PASSWORD_FALLBACK_NAMES)


def _password_fallback(value: str, body: str) -> bool:
    """Whether a fallback literal under a password's name is the password."""
    if not password_literal(body):
        return False
    slug = "-".join(body.split())
    return not (_WORD_SLUG.fullmatch(slug) and _label_slug(value, slug))


_LITERAL_SEPARATOR = re.compile(r"[-_./:]")
_WORDED_SEGMENT = re.compile(r"[a-z]+|[A-Z][a-z]*|[A-Z]+|[0-9]+|[A-Za-z]+[0-9]{1,2}|[A-Za-z0-9]{1,3}")


def _worded_literal(literal: str) -> bool:
    """Whether a literal is two or more segments that each read as a word or a number."""
    segments = [segment for segment in _LITERAL_SEPARATOR.split(literal) if segment]
    return len(segments) >= 2 and all(_WORDED_SEGMENT.fullmatch(segment) for segment in segments)


def _interpolated_literal(token: re.Match[str]) -> bool:
    """Whether a string token assembles its text from expressions ('f"{x}"', '`${x}`', C#'s '$"..."')."""
    prefix, body = (token["prefix"] or "").lower(), token["body"]
    return prefix == "$" or ("f" in prefix and "{" in body) or (token["quote"] == "`" and "${" in body)


# Below this share of digits a separated single-case value reads as an identifier
# with a version or size in it, not as a hex or base-36 token such as ``dop_v1_<64 hex>``.
_IDENTIFIER_MAX_DIGIT_SHARE = 0.25
# A value without digits is kept only when its letters mix cases the way a random
# token does; camelCase keeps upper case rarer, CONSTANT_CASE has no lower case.
_RANDOM_UPPER_SHARE = (0.3, 0.7)


def _single_case_identifier(candidate: str) -> bool:
    """Whether an assigned value is the name of another variable rather than a literal token."""
    if not _IDENTIFIER_CHAIN.fullmatch(candidate) or ("_" not in candidate and "." not in candidate):
        return False
    letters = [char for char in candidate if char.isalpha()]
    single_case = all(char.islower() for char in letters) or all(char.isupper() for char in letters)
    if not letters or not single_case:
        return False
    digits = sum(char.isdigit() for char in candidate)
    return digits / len(candidate) < _IDENTIFIER_MAX_DIGIT_SHARE


def _assigned_name(value: str) -> str:
    """The name of a ``NAME = value`` or ``NAME: value`` match, or '' when it is no assignment."""
    positions = [i for i in (value.find("="), value.find(":")) if i >= 0]
    return value[: min(positions)].rstrip(" \t\"'") if positions else ""


def _label_slug(value: str, candidate: str, *, names: bool = True) -> bool:
    """Whether a word slug assigned in ``value`` is a label rather than a generated passphrase."""
    if names and candidate.isupper() and "-" not in candidate and "." not in candidate:
        return True
    template = possessive_phrase(candidate)
    if template is not None:
        return template
    words = [word.lower() for word in _SLUG_SEPARATOR.split(candidate)]
    name = {word.lower() for word in _NAME_WORD.findall(_assigned_name(value)) if word.isalpha()}
    # Without ``names`` the slug is a password in an env or credential file.
    strengths = [1 if word in name else _label_strength(word, env=not names) for word in words]
    function, instruction, closed = _sentence_words(words, strengths)
    if not names:
        instruction = instruction and _env_instruction(words, name)
    sentence = any(word in _FUNCTION_WORDS and word not in _QUALIFIER_WORDS for word in words)
    if not instruction and ((function and not closed) or (sentence and not names)):
        return False
    if any(word in name and len(word) >= 3 for word in words):
        return True
    common = strengths.count(1)
    if 2 in strengths or common >= 2:
        return True
    if not function or (function < 2 and not (common or instruction)):
        return False
    return (instruction or common > 0) and closed


def _sentence_words(words: list[str], strengths: list[int]) -> tuple[int, bool, bool]:
    """How many function words a slug has, whether it has an instruction word, and whether it is closed."""
    function = sum(word in _FUNCTION_WORDS for word in words)
    instruction = any(_instruction_word(word) for word in words)
    closed = all(
        strength or _instruction_vocabulary(word) for word, strength in zip(words, strengths, strict=True)
    )
    return function, instruction, closed


def _name_shaped(candidate: str) -> bool:
    """Whether a value is built like a program name: snake_case, dotted, CONSTANT_CASE or camelCase."""
    return _IDENTIFIER_CHAIN.fullmatch(candidate) is not None and (
        "_" in candidate or "." in candidate or _CASE_BOUNDARY.search(candidate) is not None
    )


def _program_name(candidate: str, body: str, *, passphrase: bool) -> bool:
    """Whether a value is built like another variable's name rather than a token, by #258's shape rules."""
    if any(char.isdigit() for char in body):
        return _single_case_identifier(candidate)
    letters = [char for char in body if char.isalpha()]
    if passphrase or not letters or not _name_shaped(candidate):
        return False
    upper_share = sum(char.isupper() for char in letters) / len(letters)
    low, high = _RANDOM_UPPER_SHARE
    return upper_share < low or upper_share > high


def _high_entropy_credential(
    value: str, *, literal: str | None = None, names: bool = True, dotted: bool = False
) -> bool:
    """Require a generic assigned credential to be long, diverse and shaped like a token, not a name."""
    candidate = _assigned_value(value) if literal is None else literal
    passphrase = _WORD_SLUG.fullmatch(candidate) is not None or (
        (dotted or not names) and _DOTTED_SLUG.fullmatch(candidate) is not None
    )
    if len(candidate) < 16 or (passphrase and _label_slug(value, candidate, names=names)):
        return False
    body = re.sub(r"[^A-Za-z0-9]", "", candidate)
    if len(body) < 2 or len(set(body)) <= 2:
        return False
    adjacent = sum(abs(ord(left) - ord(right)) <= 1 for left, right in zip(body, body[1:], strict=False))
    if adjacent / (len(body) - 1) >= 0.5:
        return False
    if names and _program_name(candidate, body, passphrase=passphrase):
        return False
    counts = Counter(candidate)
    entropy = -sum((count / len(candidate)) * math.log2(count / len(candidate)) for count in counts.values())
    return entropy >= 3.0


def _random_key_body(body: str) -> bool:
    """Require a short sk- key body to mix letters and digits and look random."""
    return (
        any(char.isdigit() for char in body)
        and any(char.isalpha() for char in body)
        and sum(char in "-_" for char in body) <= 2
        and _high_entropy_credential(body)
    )


def keep_file_matches(signatures: Sequence[Signature]) -> list[bool]:
    """Which of one file's signature matches to keep.

    A coding agent's own configuration file belongs to that agent: a broader
    signature from the same vendor matching the same file would count it twice.
    """
    agents = {s.vendor for s in signatures if s.category == "coding-agent" and s.vendor}
    return [s.category == "coding-agent" or s.vendor not in agents for s in signatures]


def _generic_literal(value: str, *, code: bool, follower: str, env_file: bool = False) -> str | None:
    """The literal a generic match reports, or None when it holds no key-shaped one."""
    if _reference_value(value, code=code, follower=follower):
        return _pasted_key_read(value, follower) or _fallback_literal(value, follower)
    password = _assigned_name(value).lower().endswith(_PASSWORD_NAMES)
    names = code or not env_file or not password
    if not names and _label_phrase(value, _assigned_value(value)):
        return None
    # Outside source code a password's dotted words are a passphrase, as in an env file.
    dotted = password and not code
    return _assigned_value(value) if _high_entropy_credential(value, names=names, dotted=dotted) else None


def _active_generic_literal() -> Callable[..., str | None]:
    matcher_mod = sys.modules.get("shadowscan.signatures.matcher")
    fn: Callable[..., str | None] = getattr(matcher_mod, "_generic_literal", _generic_literal)
    return fn


def _label_phrase(value: str, candidate: str) -> bool:
    """Whether a password built like a name is a label phrase: each of its words says what it stands for."""
    if not _name_shaped(candidate):
        return False
    name = {word.lower() for word in _NAME_WORD.findall(_assigned_name(value))}
    words = [word.lower() for word in _NAME_WORD.findall(candidate)]
    if all(
        word in name or (word.isalpha() and (_label_word(word, env=True) or word in _QUALIFIER_WORDS))
        for word in words
    ):
        return True
    if not any(word in _FUNCTION_WORDS for word in words) or not _env_instruction(words, name):
        return False
    return all(
        word in name or (word.isalpha() and (_label_word(word, env=True) or _instruction_vocabulary(word)))
        for word in words
    )


# Python's environment mapping read as an attribute ('os.environ.<NAME>'),
# which no evidence pass reads as a lookup: it raises, but its name is still
# written in the code.
_ENVIRON_ATTRIBUTE = re.compile(r"os\.environ\.(?P<name>[A-Z_][A-Z0-9_]*+)")


def _pasted_key_read(value: str, follower: str) -> str | None:
    """The key pasted in place of the variable's name in an environment read, or None."""
    candidate = _assigned_value(value)
    name = environment_read_name(candidate + follower)
    if name is None:
        attribute = _ENVIRON_ATTRIBUTE.fullmatch(candidate)
        name = attribute["name"] if attribute else None
    return name if name is not None and pasted_key_name(name) else None


# The generic patterns' names whose value a person chose (DB_PASSWORD,
# SERVICE_CREDENTIAL), as opposed to the tokens a service issues (API_KEY,
# ACCESS_TOKEN, CLIENT_SECRET).
_PASSWORD_NAMES = ("password", "credential")


def reported_credential(match: Match) -> str:
    """The credential a secret match stands for: a generic match's literal, or the match itself."""
    credential = match.extra.get("credential")
    if isinstance(credential, str):
        return credential
    return _assigned_value(match.value) if match.signature_id == GENERIC_CREDENTIAL else match.value


class _CredentialJudge:
    """Judges each regex match of a secret signature as ``match_secrets`` finds it."""

    def __init__(
        self,
        text: str,
        code: bool,
        placeholder: Callable[[str], object] | None = None,
        *,
        env_file: bool = False,
    ) -> None:
        self.text, self.code, self.placeholder, self.env_file = text, code, placeholder, env_file
        self.accepted: dict[str, list[tuple[int, int]]] = {}
        self.samples: list[tuple[Signature, Signal, Any]] = []
        self._kept_samples: Counter[str] = Counter()
        self.repeats: list[tuple[Signature, Signal, Any]] = []
        self._key = os.urandom(32)
        self._seen: set[bytes] = set()
        self._locations: Counter[bytes] = Counter()
        self._uncounted: Counter[str] = Counter()

    def _repeated(self, signature_id: str, credential: str) -> bool | None:
        """Whether ``signature_id`` already counted ``credential``; records it when not."""
        keyed = hashlib.blake2b(f"{signature_id}\0{credential}".encode(), key=self._key, digest_size=16)
        digest = keyed.digest()
        self._locations[digest] += 1
        if digest not in self._seen:
            self._seen.add(digest)
            return False
        return True if self._locations[digest] <= MAX_SECRETS_PER_SIGNAL else None

    def _covered(self, signature_id: str, start: int, end: int) -> bool:
        spans = self.accepted.get(signature_id, ())
        return any(start < other_end and other_start < end for other_start, other_end in spans)

    def _credential(self, signature: Signature, match: Any) -> tuple[str | None, bool]:
        """The credential a match stands for, or None, and whether it may count toward the quota."""
        start, end = match.span()
        value = match.group(0)
        if signature.id == GENERIC_CREDENTIAL:
            follower = self.text[end : end + _FOLLOWER_CHARS]
            generic_lit = _active_generic_literal()
            credential = generic_lit(value, code=self.code, follower=follower, env_file=self.env_file)
            pasted = credential is not None and credential == _pasted_key_read(value, follower)
            return credential, not pasted or opaque_key(str(credential))
        if signature.id == UNATTRIBUTED_KEY and len(value) - len("sk-") < _SHORT_KEY_BODY:
            if self._covered(GENERIC_CREDENTIAL, start, end) or not _random_key_body(value[len("sk-") :]):
                return None, True
        return value, True

    def __call__(self, signature: Signature, signal: Signal, match: Any) -> bool:
        start, end = match.span()
        if self._covered(signature.id, start, end):
            return False
        credential, counted = self._credential(signature, match)
        if credential is None:
            return False
        if self.placeholder is not None and self.placeholder(credential):
            if self._kept_samples[signature.id] < MAX_SECRETS_PER_SIGNAL:
                self._kept_samples[signature.id] += 1
                self.accepted.setdefault(signature.id, []).append((start, end))
                self.samples.append((signature, signal, match))
            return False
        repeated = self._repeated(signature.id, credential)
        if repeated is None:
            return False
        if not (repeated or counted):
            if self._uncounted[signature.id] >= MAX_SECRETS_PER_SIGNAL:
                return False
            self._uncounted[signature.id] += 1
            repeated = True
        self.accepted.setdefault(signature.id, []).append((start, end))
        if repeated:
            self.repeats.append((signature, signal, match))  # a location, not a counted credential
            return False
        return True


def keep_secret_matches(
    matches: Sequence[tuple[str, str, int | None]],
    *,
    code: bool = False,
    followers: Sequence[str] | None = None,
    env_file: bool = False,
) -> list[bool]:
    """Which ``(signature id, value, line)`` secret matches to keep."""
    credentials = _kept_credentials(matches, code=code, followers=followers, env_file=env_file)
    return [credential is not None for credential in credentials]


def _kept_credentials(
    matches: Sequence[tuple[str, str, int | None]],
    *,
    code: bool = False,
    followers: Sequence[str] | None = None,
    env_file: bool = False,
) -> list[str | None]:
    """The credential each match of ``keep_secret_matches`` stands for, or None where it is not kept."""
    generic_lit = _active_generic_literal()
    after = list(followers) if followers is not None else [""] * len(matches)
    short = [
        signature_id == UNATTRIBUTED_KEY and len(value) - len("sk-") < _SHORT_KEY_BODY
        for signature_id, value, _ in matches
    ]
    specific: dict[int | None, list[str]] = {}
    for (signature_id, value, line), is_short in zip(matches, short, strict=True):
        if signature_id != GENERIC_CREDENTIAL and not is_short:
            specific.setdefault(line, []).append(value)
    kept: list[str | None] = []
    generic: dict[int | None, list[str]] = {}
    for (signature_id, value, line), follower in zip(matches, after, strict=True):
        if signature_id != GENERIC_CREDENTIAL:
            kept.append(value)
            continue
        literal = generic_lit(value, code=code, follower=follower, env_file=env_file)
        others = specific.get(line, ())
        if literal is None or any(other in value or other in literal or literal in other for other in others):
            kept.append(None)
            continue
        kept.append(literal)
        generic.setdefault(line, []).extend((value, literal))
    for position, ((_, value, line), is_short) in enumerate(zip(matches, short, strict=True)):
        if is_short:
            covered = any(value in other for other in generic.get(line, ()))
            kept[position] = None if covered or not _random_key_body(value[len("sk-") :]) else value
    return kept
