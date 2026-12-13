"""Unit tests for deterministic lockfile parity checking and header-preserving refresh (tools/lockfiles.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tools import lockfiles

_SHA = "a" * 64


def _write_minimal_repo(root: Path) -> None:
    (root / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools==84.2.1", "wheel==0.48.0"]\n'
        'build-backend = "setuptools.build_meta"\n\n'
        "[project]\n"
        'name = "demo"\nversion = "0.1.0"\n'
        'dependencies = ["click>=8.5.0,<9"]\n\n'
        "[project.optional-dependencies]\n"
        'cloud = ["boto3>=1.43.0,<2"]\n'
        'dev = ["pytest>=9.0,<10", "ruff>=0.17.1,<1", "mypy>=2.0,<3"]\n'
        'docs = ["mkdocs-material>=9.7.7,<10"]\n',
        encoding="utf-8",
    )
    (root / "requirements-ci-constraints.txt").write_text(
        "# Constraints header\nfilelock==4.3.0\nmypy==2.4.1\npytest==9.2.0\nruff==0.17.6\n",
        encoding="utf-8",
    )
    (root / "requirements.lock").write_text(
        f"# Runtime header\nclick==8.5.0 \\\n    --hash=sha256:{_SHA}\n"
        f"boto3==1.43.114 \\\n    --hash=sha256:{_SHA}\n",
        encoding="utf-8",
    )
    (root / "requirements-build.lock").write_text(
        f"# Build header\nsetuptools==84.2.1 \\\n    --hash=sha256:{_SHA}\n"
        f"wheel==0.48.0 \\\n    --hash=sha256:{_SHA}\n",
        encoding="utf-8",
    )
    (root / "requirements-ci.lock").write_text(
        f"# CI header\nclick==8.5.0 \\\n    --hash=sha256:{_SHA}\n"
        f"filelock==4.3.0 \\\n    --hash=sha256:{_SHA}\n"
        f"mypy==2.4.1 \\\n    --hash=sha256:{_SHA}\n"
        f"pytest==9.2.0 \\\n    --hash=sha256:{_SHA}\n"
        f"ruff==0.17.6 \\\n    --hash=sha256:{_SHA}\n",
        encoding="utf-8",
    )
    (root / "requirements-docs.lock").write_text(
        f"# Docs header\nclick==8.5.0 \\\n    --hash=sha256:{_SHA}\n"
        f"mkdocs-material==9.7.7 \\\n    --hash=sha256:{_SHA}\n",
        encoding="utf-8",
    )
    (root / ".pre-commit-config.yaml").write_text(
        "repos:\n"
        "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
        "    rev: 9026c9127e153371d7a78dfcb0c45ae2046a3d10 # v0.17.6\n"
        "  - repo: https://github.com/pre-commit/mirrors-mypy\n"
        "    rev: ad26ebfa797fcb9b8f83275937c1c1d6e126719c # v2.4.1\n"
        "    hooks:\n"
        "      - id: mypy\n"
        "        additional_dependencies:\n"
        "          - click==8.5.0\n",
        encoding="utf-8",
    )


def test_live_repository_lockfiles_pass_check() -> None:
    assert lockfiles.check_lockfiles(lockfiles.ROOT) == []
    assert lockfiles.main(["check"]) == 0


def test_minimal_repo_passes_and_catches_dependabot_constraint_drift(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write_minimal_repo(tmp_path)
    assert lockfiles.check_lockfiles(tmp_path) == []

    # Simulate a Dependabot PR bumping requirements-ci-constraints.txt without refreshing requirements-ci.lock.
    constraints = tmp_path / "requirements-ci-constraints.txt"
    constraints.write_text(
        constraints.read_text(encoding="utf-8").replace("filelock==4.3.0", "filelock==4.4.0"),
        encoding="utf-8",
    )
    assert lockfiles.main(["check", "--root", str(tmp_path)]) == 1
    stderr = capsys.readouterr().err
    assert "requirements-ci.lock: filelock is 4.3.0, expected 4.4.0" in stderr
    assert "python -m tools.lockfiles refresh --lock ci" in stderr


def test_detects_build_pin_floor_hash_pairwise_unreviewed_and_precommit_drift(tmp_path: Path) -> None:
    _write_minimal_repo(tmp_path)

    # 1. Build-system pin drift + floor drift
    (tmp_path / "pyproject.toml").write_text(
        (tmp_path / "pyproject.toml")
        .read_text(encoding="utf-8")
        .replace("setuptools==84.2.1", "setuptools==85.0.0")
        .replace("click>=8.5.0,<9", "click>=8.6.0,<9"),
        encoding="utf-8",
    )
    # 2. Pairwise mismatch + unreviewed CI lock entry
    (tmp_path / "requirements-docs.lock").write_text(
        f"# Docs header\nclick==8.4.0 \\\n    --hash=sha256:{_SHA}\n"
        f"mkdocs-material==9.7.7 \\\n    --hash=sha256:{_SHA}\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements-ci.lock").write_text(
        (tmp_path / "requirements-ci.lock").read_text(encoding="utf-8")
        + f"mystery-pkg==1.0.0 \\\n    --hash=sha256:{_SHA}\n",
        encoding="utf-8",
    )
    # 3. Pre-commit ruff drift
    (tmp_path / ".pre-commit-config.yaml").write_text(
        (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8").replace("# v0.17.6", "# v0.17.0"),
        encoding="utf-8",
    )

    errors = "\n".join(lockfiles.check_lockfiles(tmp_path))
    assert "requirements-build.lock: setuptools is 84.2.1, expected 85.0.0" in errors
    assert "violates pyproject.toml specifier 'click>=8.6.0,<9'" in errors
    assert "shared pin mismatch for click" in errors
    assert "mystery-pkg" in errors
    assert "ruff-pre-commit version v0.17.0" in errors

    # 4. Missing sha256 digest fails fast during hash coverage check
    (tmp_path / "requirements-build.lock").write_text("setuptools==84.2.1\n", encoding="utf-8")
    hash_errors = "\n".join(lockfiles.check_lockfiles(tmp_path))
    assert "missing --hash=sha256 digests" in hash_errors


def test_refresh_preserves_lockfile_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_minimal_repo(tmp_path)
    # Drift filelock in constraints so refresh --lock ci heals it.
    (tmp_path / "requirements-ci-constraints.txt").write_text(
        "# Constraints header\nfilelock==4.4.0\nmypy==2.4.1\npytest==9.2.0\nruff==0.17.6\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(lockfiles.shutil, "which", lambda tool: f"/usr/bin/{tool}")

    def fake_run(cmd: list[str], **kwargs: Any) -> None:
        out_idx = cmd.index("--output-file") + 1
        out_file = Path(cmd[out_idx])
        out_file.write_text(
            f"# tool banner to strip\nclick==8.5.0 \\\n    --hash=sha256:{_SHA}\n"
            f"filelock==4.4.0 \\\n    --hash=sha256:{_SHA}\n"
            f"mypy==2.4.1 \\\n    --hash=sha256:{_SHA}\n"
            f"pytest==9.2.0 \\\n    --hash=sha256:{_SHA}\n"
            f"ruff==0.17.6 \\\n    --hash=sha256:{_SHA}\n",
            encoding="utf-8",
        )

    monkeypatch.setattr(lockfiles.subprocess, "run", fake_run)
    assert lockfiles.main(["refresh", "--lock", "ci", "--root", str(tmp_path)]) == 0
    refreshed = (tmp_path / "requirements-ci.lock").read_text(encoding="utf-8")
    assert refreshed.startswith("# CI header\nclick==8.5.0")
    assert "# tool banner to strip" not in refreshed
