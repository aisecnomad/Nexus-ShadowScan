"""Offline checks for the contributor lock refresh command."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tools import refresh_ci_lock as lock

FILES = (lock.INPUT, lock.CI, lock.BUILD, lock.DOCS, lock.HOOKS)


@pytest.fixture
def checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in FILES:
        shutil.copyfile(lock.ROOT / name, tmp_path / name)

    # The existing checked-in lock models a successful uv resolution. Never
    # consult the live package index from a repository test.
    def resolver(args: list[str], **kwargs: str) -> str:
        ci = (lock.ROOT / lock.CI).read_text(encoding="utf-8")
        if args == ["uv", "--version"]:
            return "uv " + ci.split("Generated universally with uv ")[1].split()[0]
        assert args[:3] == ["uv", "pip", "compile"]
        assert {"--generate-hashes", "--no-build", "--universal", lock.INPUT, "requirements.lock"} <= set(
            args
        )
        assert "packaging==" not in kwargs["input"]
        assert "setuptools==" in kwargs["input"]
        return ci

    monkeypatch.setattr(lock.subprocess, "check_output", resolver)
    return tmp_path


def _snapshot(root: Path) -> dict[str, bytes]:
    return {name: (root / name).read_bytes() for name in FILES}


def test_preview_and_write_sync_only_reviewed_pins(
    checkout: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    expected = _snapshot(checkout)
    for name in (lock.CI, lock.BUILD, lock.DOCS):
        path = checkout / name
        original = path.read_text(encoding="utf-8")
        changed = re.sub(
            r"(packaging|platformdirs|colorama|filelock|types-pyyaml)==[\w.]+", r"\g<1>==0", original
        )
        # Replace the hashes of stale entries too, including colorama's
        # conditional CI pin and unconditional docs pin.
        changed = lock.ENTRY.sub(
            lambda m: re.sub("[a-f0-9]{64}", "0" * 64, m[0]) if m[2] == "0" else m[0], changed
        )
        path.write_text(changed, encoding="utf-8")
    hooks = checkout / lock.HOOKS
    config = hooks.read_text(encoding="utf-8")
    hooks.write_text(re.sub(r"types-PyYAML==\S+", "types-PyYAML==0", config), encoding="utf-8")
    before = _snapshot(checkout)
    assert lock.refresh(checkout, write=False) == 1
    assert _snapshot(checkout) == before
    preview = capsys.readouterr().out
    assert all(f"+++ b/{name}" in preview for name in FILES if name != lock.INPUT)
    assert lock.refresh(checkout, write=True) == 0
    assert _snapshot(checkout) == expected
    assert lock.refresh(checkout, write=False) == 0
    assert not capsys.readouterr().out


@pytest.mark.parametrize(
    ("name", "pattern", "replacement", "error"),
    [
        (lock.CI, r"Generated universally with uv [\d.]+", "Generated universally with uv 0", "uv version"),
        (lock.CI, r"sha256:[a-f0-9]{64}", "sha256:" + "0" * 64, "hashes changed"),
        (lock.CI, r"sha256:[a-f0-9]{64}", "sha256:short", "SHA-256"),
        (lock.CI, r"colorama==[\w.]+ ; sys_platform", "colorama==0 ; other_marker", "marker change"),
        (lock.CI, r"filelock==", "new-name==", "dependency set"),
        (lock.INPUT, r"filelock==", "filelock>=", "unique exact pins"),
        (lock.INPUT, r"filelock==", "filelock==1\nFileLock==", "unique exact pins"),
        (lock.HOOKS, r"types-PyYAML==", "missing==", "hook pin"),
        (lock.HOOKS, r"ruff-pre-commit\n    rev: ", "ruff-pre-commit\n    rev: v", "verify and pin"),
    ],
)
def test_failed_review_leaves_checkout_unchanged(
    checkout: Path, name: str, pattern: str, replacement: str, error: str
) -> None:
    path = checkout / name
    raw = path.read_text(encoding="utf-8")
    path.write_text(re.sub(pattern, replacement, raw, count=1), encoding="utf-8")
    before = _snapshot(checkout)
    with pytest.raises(ValueError, match=error):
        lock.refresh(checkout, write=True)
    assert _snapshot(checkout) == before


def test_resolver_failure_does_not_write(checkout: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> str:
        raise subprocess.CalledProcessError(1, ["uv"])

    monkeypatch.setattr(lock.subprocess, "check_output", fail)
    before = _snapshot(checkout)
    with pytest.raises(subprocess.CalledProcessError):
        lock.refresh(checkout, write=True)
    assert _snapshot(checkout) == before
