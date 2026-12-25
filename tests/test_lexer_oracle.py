"""Unit tests for the ADR-004 Option C tree-sitter differential lexer oracle (tools/lexer_oracle.py)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tools import lexer_oracle


class _FakeNode:
    def __init__(
        self,
        ntype: str,
        start_byte: int,
        end_byte: int,
        *,
        is_named: bool = True,
        has_error: bool = False,
        children: tuple[_FakeNode, ...] = (),
    ) -> None:
        self.type = ntype
        self.start_byte = start_byte
        self.end_byte = end_byte
        self.is_named = is_named
        self.has_error = has_error
        self.children = children


class _FakeTree:
    def __init__(self, root: _FakeNode) -> None:
        self.root_node = root


def test_first_nonwhitespace_discrepancy_ignores_pure_whitespace_span_differences() -> None:
    source = "// comment\nconst x = 1;\n"
    # ShadowScan stops line comments at \n (offset 10); Rust/TS grammars can include \n (offset 11).
    assert (
        lexer_oracle.first_nonwhitespace_discrepancy("sample.rs", ".rs", source, [(0, 10)], [(0, 11)]) is None
    )


def test_first_nonwhitespace_discrepancy_pinpoints_real_mismatch() -> None:
    source = 'const s = "secret";\nconst live = run();\n'
    # Suppose a broken lexer failed to mask `"secret"` at [10:18].
    diff = lexer_oracle.first_nonwhitespace_discrepancy("sample.js", ".js", source, [], [(10, 18)])
    assert diff is not None
    assert diff.label == "sample.js"
    assert diff.offset == 10
    assert diff.line == 1
    assert diff.column == 11
    assert diff.shadowscan_masked is False
    assert diff.treesitter_masked is True


def test_main_skips_cleanly_or_fails_closed_when_tree_sitter_missing(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(lexer_oracle, "load_parsers", lambda: None)

    assert lexer_oracle.main(["--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"status": "skipped", "reason": "tree_sitter_not_installed"}

    assert lexer_oracle.main(["--require-tree-sitter"]) == 2
    err = capsys.readouterr().err
    assert "requirements-oracle.lock" in err and "--require-hashes" in err


def test_run_oracle_detects_synthetic_lexer_regression_and_skips_incomplete_or_errors() -> None:
    source = 'const x = "inert";\n'
    raw = source.encode("utf-8")
    str_start = raw.index(b'"inert"')
    str_end = str_start + len(b'"inert"')

    good_tree = _FakeTree(
        _FakeNode(
            "program",
            0,
            len(raw),
            children=(_FakeNode("string", str_start, str_end),),
        )
    )
    err_tree = _FakeTree(_FakeNode("program", 0, len(raw), has_error=True))
    parsers: dict[str, tuple[bool, Any]] = {
        ".js": (True, lambda data: err_tree if b"SYNTAX_ERR" in data else good_tree),
    }

    # Matching lexer -> 0 discrepancies; incomplete & grammar-error samples counted separately.
    samples = [
        ("ok.js", ".js", source),
        ("inc.js", ".js", "const u = /* unterminated\n"),
        ("err.js", ".js", "SYNTAX_ERR"),
    ]
    clean_report = lexer_oracle.run_oracle(samples, parsers)
    assert clean_report.checked_samples == 3
    assert clean_report.compared_samples == 1
    assert clean_report.skipped_incomplete == 1
    assert clean_report.skipped_grammar_error == 1
    assert clean_report.discrepancies == ()

    # Broken lexer returning empty spans on `ok.js` -> discrepancy caught!
    broken_report = lexer_oracle.run_oracle(
        [("ok.js", ".js", source)],
        parsers,
        lexer_fn=lambda *_args, **_kwargs: ([], False),
    )
    assert len(broken_report.discrepancies) == 1
    assert broken_report.discrepancies[0].label == "ok.js"


def test_iter_path_samples_skips_symlinks(tmp_path: Path) -> None:
    real_file = tmp_path / "real.js"
    real_file.write_text("const x = 1;\n", encoding="utf-8")
    outside = tmp_path / "outside.js"
    outside.write_text("const y = 2;\n", encoding="utf-8")
    link = tmp_path / "sub" / "linked.js"
    link.parent.mkdir()
    link.symlink_to(outside)

    collected = [label for label, _, _ in lexer_oracle._iter_path_samples([real_file, link, link.parent])]
    assert collected == [str(real_file)]


def test_builtin_cases_pass_when_tree_sitter_is_installed() -> None:
    parsers = lexer_oracle.load_parsers()
    if parsers is None:
        pytest.skip("tree-sitter oracle packages are installed from requirements-oracle.lock only")
    samples = [(label, Path(label).suffix.lower(), src) for label, src in lexer_oracle.BUILTIN_CASES]
    report = lexer_oracle.run_oracle(samples, parsers)
    assert report.compared_samples == len(lexer_oracle.BUILTIN_CASES)
    assert report.discrepancies == ()


def test_required_bundled_comparison_fails_on_lost_coverage(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tree = _FakeTree(_FakeNode("program", 0, 5, has_error=True))
    monkeypatch.setattr(lexer_oracle, "load_parsers", lambda: {".js": (True, lambda data: tree)})
    monkeypatch.setattr(lexer_oracle, "_iter_default_samples", lambda: [("fixture.js", ".js", "a = ;")])
    assert lexer_oracle.main(["--require-tree-sitter", "--json"]) != 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "failed"
    assert payload["compared_samples"] == 0


@pytest.mark.parametrize("options", [[], ["--json"]])
def test_discrepancy_output_omits_source_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], options: list[str]
) -> None:
    sample = tmp_path / "sample.js"
    sample.write_text('const s = "private-example";\n', encoding="utf-8")
    tree = _FakeTree(_FakeNode("program", 0, 28))
    monkeypatch.setattr(lexer_oracle, "load_parsers", lambda: {".js": (True, lambda data: tree)})
    assert lexer_oracle.main([str(sample), *options]) == 1
    out, err = capsys.readouterr()
    assert "private-example" not in out + err
    assert "sample.js" in out + err
