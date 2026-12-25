"""Exercise the operator command with synthetic bytes and a strictly local GitHub CLI double."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from tools.release import verify

COMMIT = "a" * 40
CONTENTS = b"synthetic distribution, never parsed"
DIGEST = hashlib.sha256(CONTENTS).hexdigest()
WHEEL = "nexusshadowscan-0.1.4-py3-none-any.whl"
PINS = ["--commit", COMMIT, "--sha256", DIGEST]


@pytest.fixture(autouse=True)
def gh(monkeypatch: pytest.MonkeyPatch) -> Mock:
    run = Mock(return_value=subprocess.CompletedProcess(["gh"], 0))
    monkeypatch.setattr(verify.subprocess, "run", run)
    return run


@pytest.fixture
def wheel(tmp_path: Path) -> Path:
    path = tmp_path / WHEEL
    path.write_bytes(CONTENTS)
    return path


@pytest.mark.parametrize("name", [WHEEL, "nexusshadowscan-1.2.3rc1.tar.gz"])
def test_exact_provenance_and_digest(
    tmp_path: Path, name: str, gh: Mock, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GH_HOST", "other.invalid")
    path = tmp_path / name
    path.write_bytes(CONTENTS)
    verify.main([*PINS, name])
    gh.assert_called_once()
    (command,) = gh.call_args.args
    assert command == [
        "gh",
        "attestation",
        "verify",
        str(path),
        "--repo",
        "aisecnomad/Nexus-ShadowScan",
        "--signer-workflow",
        "aisecnomad/Nexus-ShadowScan/.github/workflows/release.yml",
        "--source-ref",
        "refs/heads/main",
        "--source-digest",
        COMMIT,
        "--signer-digest",
        COMMIT,
        "--deny-self-hosted-runners",
    ]
    kwargs = gh.call_args.kwargs
    assert kwargs["env"]["GH_HOST"] == "github.com"
    assert kwargs["env"]["GH_PROMPT_DISABLED"] == "1"
    assert kwargs["timeout"] == 180
    assert kwargs["stdin"] == kwargs["stdout"] == kwargs["stderr"] == subprocess.DEVNULL
    assert json.loads(capsys.readouterr().out) == {
        "artifact": name,
        "sha256": DIGEST,
        "commit": COMMIT,
        "repository": "aisecnomad/Nexus-ShadowScan",
    }
    assert path.read_bytes() == CONTENTS


@pytest.mark.parametrize(
    "pins",
    [
        [],
        PINS[:2],
        PINS[2:],
        [*PINS, "--sha256", DIGEST],
        [*PINS, "--commit", COMMIT],
        ["--commit", COMMIT[:7], "--sha256", DIGEST],
        ["--commit", "0" * 40, "--sha256", DIGEST],
        ["--commit", COMMIT, "--sha256", "0" * 64],
        ["--commit", COMMIT, "--sha256", DIGEST.upper()],
        ["--commit", COMMIT, "--sha256", "b" * 64],
        [*PINS, "--repo", "other/repo"],
    ],
)
def test_rejects_ambiguous_missing_or_wrong_pins_before_gh(wheel: Path, pins: list[str], gh: Mock) -> None:
    with pytest.raises(SystemExit) as exc:
        verify.main([*pins, str(wheel)])
    assert exc.value.code == 2
    gh.assert_not_called()


@pytest.mark.parametrize("kind", ["missing", "directory", "fifo", "symlink", "parent-link", "empty", "name"])
def test_rejects_non_distribution_inputs(wheel: Path, kind: str, gh: Mock) -> None:
    digest = DIGEST
    if kind == "parent-link":
        link = wheel.parent / "shortcut"
        link.symlink_to(wheel.parent, target_is_directory=True)
        wheel = link / WHEEL
    elif kind == "name":
        wheel = wheel.rename(wheel.parent / "other-0.1.4-py3-none-any.whl")
    elif kind == "empty":
        wheel.write_bytes(b"")
        digest = hashlib.sha256(b"").hexdigest()
    else:
        other = wheel.rename(wheel.parent / "other")
        if kind == "directory":
            wheel.mkdir()
        elif kind == "fifo":
            os.mkfifo(wheel)
        elif kind == "symlink":
            wheel.symlink_to(other)
    with pytest.raises(SystemExit) as exc:
        verify.main(["--sha256", digest, "--commit", COMMIT, str(wheel)])
    assert exc.value.code == 2
    gh.assert_not_called()


@pytest.mark.parametrize("change", ["rewrite", "replace-identical", "remove", "link"])
def test_successful_gh_cannot_approve_a_changed_path(
    wheel: Path, change: str, gh: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    def swap(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        if change == "rewrite":
            wheel.write_bytes(b"x" * len(CONTENTS))
        elif change == "remove":
            wheel.unlink()
        else:
            other = wheel.parent / "replacement"
            other.write_bytes(CONTENTS)
            if change == "link":
                wheel.unlink()
                wheel.symlink_to(other)
            else:
                other.replace(wheel)
        return subprocess.CompletedProcess(["gh"], 0)

    gh.side_effect = swap
    with pytest.raises(SystemExit) as exc:
        verify.main([*PINS, str(wheel)])
    assert exc.value.code == 2
    gh.assert_called_once()
    assert not capsys.readouterr().out


@pytest.mark.parametrize(
    "failure", [1, 2, 4, -9, FileNotFoundError("private"), subprocess.TimeoutExpired("private", 180)]
)
def test_cli_failure_never_produces_receipt_or_remote_text(
    wheel: Path, gh: Mock, failure: int | Exception, capsys: pytest.CaptureFixture[str]
) -> None:
    if isinstance(failure, int):
        gh.return_value = subprocess.CompletedProcess(["gh"], failure, stdout="private", stderr="private")
    else:
        gh.side_effect = failure
    with pytest.raises(SystemExit) as exc:
        verify.main([*PINS, str(wheel)])
    assert exc.value.code == 2
    gh.assert_called_once()
    output = capsys.readouterr()
    assert output.out == ""
    assert "private" not in output.err
