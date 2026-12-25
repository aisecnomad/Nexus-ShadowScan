"""Deterministic hash-lock parity verification and header-preserving refresh CLI.

Checks shared pins, numeric direct requirements, hook versions and SHA-256 hash coverage.
The installer verifies the downloaded artifact bytes against the recorded digests.
Refresh stages and validates the compiled locks before replacing ``requirements.lock``,
``requirements-ci.lock``, and ``requirements-docs.lock`` without stripping their reviewed headers.

Usage:
    python -m tools.lockfiles check [--root PATH]
    python -m tools.lockfiles refresh [--lock {all,runtime,ci,docs}] [--root PATH]
"""

from __future__ import annotations

import argparse
import itertools
import operator
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from tools import refresh_ci_lock

ROOT: Final = Path(__file__).resolve().parents[1]

COMBINED_LOCKS: Final[tuple[str, ...]] = (
    "requirements.lock",
    "requirements-build.lock",
    "requirements-ci.lock",
    "requirements-docs.lock",
)

_PIN_RE: Final = re.compile(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9.+!-]+)")
_CONSTRAINT_RE: Final = re.compile(_PIN_RE.pattern + r"(?:\s*;[^#\\]+)?")
_HASH_RE: Final = re.compile(r"--hash=sha256:[0-9a-f]{64}")
_REQ_SPLIT_RE: Final = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")
_RELEASE_RE: Final = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_BOUND_RE: Final = re.compile(r"(>=|<=|==|!=|<|>)\s*([0-9]+(?:\.[0-9]+)*)")
_BOUNDS: Final = {
    "==": operator.eq,
    "!=": operator.ne,
    ">=": operator.ge,
    "<=": operator.le,
    ">": operator.gt,
    "<": operator.lt,
}
_PRECOMMIT_REPO_RE: Final = re.compile(
    r"^  - repo: https://github\.com/[^/]+/(?P<name>[\w-]+)\n"
    r"    rev: (?P<sha>[0-9a-f]{40}) # v(?P<version>\S+)$",
    re.MULTILINE,
)
_PRECOMMIT_ADD_DEP_RE: Final = re.compile(r"^\s+- ([A-Za-z0-9_.-]+)==(\S+)$", re.MULTILINE)


@dataclass(frozen=True)
class LockEntry:
    name: str
    version: str
    hashes: int


def normalize_package_name(name: str) -> str:
    """Normalize a PEP 503 package name to lowercase hyphen-separated form."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _version_key(version: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in version.split("."):
        digits = re.match(r"^(\d+)", token)
        parts.append(int(digits.group(1)) if digits else 0)
    return tuple(parts)


def _version_satisfies(locked_version: str, specifiers: str) -> bool:
    if not specifiers:
        return True
    # This pre-install check has only the standard library. Reject syntax outside
    # the project's numeric release subset instead of dropping unknown clauses.
    if not _RELEASE_RE.fullmatch(locked_version):
        return False
    actual = _version_key(locked_version)
    for clause in specifiers.split(","):
        match = _BOUND_RE.fullmatch(clause.strip())
        if not match:
            return False
        op, target_str = match.groups()
        target = _version_key(target_str)
        width = max(len(actual), len(target))
        lhs = actual + (0,) * (width - len(actual))
        rhs = target + (0,) * (width - len(target))
        if not _BOUNDS[op](lhs, rhs):
            return False
    return True


def parse_lockfile(path: Path) -> dict[str, LockEntry]:
    """Parse ``package==version`` blocks and count SHA-256 digests per entry."""
    text = path.read_text(encoding="utf-8")
    entries: dict[str, LockEntry] = {}
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            idx += 1
            continue
        start = idx + 1
        block_lines = []
        while lines[idx].endswith("\\"):
            block_lines.append(lines[idx][:-1])
            idx += 1
            if idx == len(lines):
                raise ValueError(f"{path.name}:{start}: unfinished line continuation")
        block_lines.append(lines[idx])
        # Only standalone options count. A digest inside a comment or a
        # malformed token does not make the requirement hash-locked.
        pin, *options = re.split(r"(?<!\s)\s+(?=--)", "".join(block_lines).rstrip())
        match = _CONSTRAINT_RE.fullmatch(pin)
        if match is None:
            raise ValueError(f"{path.name}:{start}: expected an exact pin with SHA-256 hashes")
        raw_name, version = match.groups()
        norm = normalize_package_name(raw_name)
        if not options:
            raise ValueError(f"{path.name}: missing --hash=sha256 digests for {norm}")
        if not all(_HASH_RE.fullmatch(option) for option in options):
            raise ValueError(f"{path.name}: malformed hash for {norm}")
        prev = entries.get(norm)
        if prev is not None and prev.version != version:
            raise ValueError(
                f"{path.name}: conflicting duplicate pins for {norm} ({prev.version}, {version})"
            )
        entries[norm] = LockEntry(
            name=raw_name,
            version=version,
            hashes=len(options) + (prev.hashes if prev is not None else 0),
        )
        idx += 1
    return entries


def parse_constraints(path: Path) -> dict[str, str]:
    constraints: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _CONSTRAINT_RE.fullmatch(stripped)
        if match is None or normalize_package_name(match.group(1)) in constraints:
            raise ValueError(f"{path.name}: expected unique exact pins")
        constraints[normalize_package_name(match.group(1))] = match.group(2)
    return constraints


def extract_header(path: Path) -> str:
    """Return leading ``#`` comment lines (with trailing newline) from ``path``."""
    header_lines: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or (not line.strip() and header_lines):
            header_lines.append(line)
        else:
            break
    while header_lines and not header_lines[-1].strip():
        header_lines.pop()
    return ("\n".join(header_lines) + "\n") if header_lines else ""


def _check_build_and_constraints(
    pyproject: dict[str, Any],
    constraints: dict[str, str],
    locks: dict[str, dict[str, LockEntry]],
) -> list[str]:
    errors: list[str] = []
    build_requires = pyproject.get("build-system", {}).get("requires", [])
    build_lock = locks["requirements-build.lock"]
    for req in build_requires:
        match = _PIN_RE.fullmatch(req.strip())
        if match is None:
            errors.append(f"pyproject.toml [build-system].requires entry {req!r} is not an exact == pin")
            continue
        norm = normalize_package_name(match.group(1))
        expected = match.group(2)
        locked = build_lock.get(norm)
        if locked is None or locked.version != expected:
            actual = locked.version if locked is not None else "<missing>"
            errors.append(
                f"requirements-build.lock: {norm} is {actual}, expected {expected} from pyproject.toml"
            )

    ci_lock = locks["requirements-ci.lock"]
    for norm, expected in sorted(constraints.items()):
        locked = ci_lock.get(norm)
        if locked is None or locked.version != expected:
            actual = locked.version if locked is not None else "<missing>"
            errors.append(
                f"requirements-ci.lock: {norm} is {actual}, expected {expected} "
                f"from requirements-ci-constraints.txt "
                f"(remediate: python -m tools.lockfiles refresh --lock ci)"
            )

    reviewed = set(constraints) | set(locks["requirements.lock"]) | set(locks["requirements-build.lock"])
    unreviewed = sorted(set(ci_lock) - reviewed)
    if unreviewed:
        errors.append(
            f"requirements-ci.lock pins packages absent from reviewed inputs: {unreviewed} "
            f"(add exact pins to requirements-ci-constraints.txt and refresh)"
        )
    return errors


def _check_direct_requirements(
    pyproject: dict[str, Any],
    locks: dict[str, dict[str, LockEntry]],
) -> list[str]:
    errors: list[str] = []
    project = pyproject.get("project", {})
    core_deps: list[str] = list(project.get("dependencies", []))
    optional: dict[str, list[str]] = project.get("optional-dependencies", {})
    runtime_deps = core_deps.copy()
    for group in ("cloud", "aws", "gcp", "azure", "oci"):
        runtime_deps.extend(optional.get(group, []))
    targets: tuple[tuple[str, str, list[str]], ...] = (
        ("requirements.lock", "runtime", runtime_deps),
        ("requirements-ci.lock", "ci", core_deps + list(optional.get("dev", []))),
        ("requirements-docs.lock", "docs", list(optional.get("docs", []))),
    )
    for lock_name, refresh_key, reqs in targets:
        locked = locks[lock_name]
        for req in reqs:
            match = _REQ_SPLIT_RE.fullmatch(req.strip())
            if match is None:
                errors.append(f"pyproject.toml: unsupported direct requirement {req!r}")
                continue
            norm = normalize_package_name(match.group(1))
            spec = match.group(2).strip()
            entry = locked.get(norm)
            if entry is None:
                errors.append(
                    f"{lock_name}: omits direct requirement {req!r} "
                    f"(remediate: python -m tools.lockfiles refresh --lock {refresh_key})"
                )
            elif not _version_satisfies(entry.version, spec):
                errors.append(
                    f"{lock_name}: {norm}=={entry.version} violates pyproject.toml specifier {req!r} "
                    "or uses unsupported syntax "
                    f"(remediate: python -m tools.lockfiles refresh --lock {refresh_key})"
                )
    return errors


def _check_pairwise_and_precommit(
    root: Path,
    constraints: dict[str, str],
    locks: dict[str, dict[str, LockEntry]],
) -> list[str]:
    errors: list[str] = []
    for left, right in itertools.combinations(sorted(locks), 2):
        left_map, right_map = locks[left], locks[right]
        for pkg in sorted(left_map.keys() & right_map.keys()):
            if left_map[pkg].version != right_map[pkg].version:
                errors.append(
                    f"shared pin mismatch for {pkg}: {left} has {left_map[pkg].version} "
                    f"but {right} has {right_map[pkg].version}"
                )
    precommit_path = root / ".pre-commit-config.yaml"
    if not precommit_path.is_file():
        return [*errors, "missing .pre-commit-config.yaml"]
    precommit_text = precommit_path.read_text(encoding="utf-8")
    hook_versions = {m.group("name"): m.group("version") for m in _PRECOMMIT_REPO_RE.finditer(precommit_text)}
    for hook_repo, pkg_key in (("ruff-pre-commit", "ruff"), ("mirrors-mypy", "mypy")):
        if hook_repo not in hook_versions or pkg_key not in constraints:
            errors.append(f"missing or malformed hook or constraint for {hook_repo}")
        elif hook_versions[hook_repo] != constraints[pkg_key]:
            errors.append(
                f".pre-commit-config.yaml: {hook_repo} version v{hook_versions[hook_repo]} "
                f"differs from requirements-ci-constraints.txt {pkg_key}=={constraints[pkg_key]}"
            )
    combined_versions = {
        pkg: entry.version
        for lock_name in ("requirements.lock", "requirements-ci.lock")
        for pkg, entry in locks[lock_name].items()
    }
    for dep_name, dep_ver in _PRECOMMIT_ADD_DEP_RE.findall(precommit_text):
        norm = normalize_package_name(dep_name)
        if norm in combined_versions and combined_versions[norm] != dep_ver:
            errors.append(
                f".pre-commit-config.yaml: additional_dependencies {dep_name}=={dep_ver} "
                f"differs from locked {norm}=={combined_versions[norm]}"
            )
    return errors


def check_lockfiles(root: Path = ROOT) -> list[str]:
    """Return a list of human-readable drift errors across ``root``'s lockfiles (empty if clean)."""
    required_files = ("pyproject.toml", "requirements-ci-constraints.txt", *COMBINED_LOCKS)
    missing_files = [name for name in required_files if not (root / name).is_file()]
    if missing_files:
        return [f"missing required dependency files: {missing_files}"]

    try:
        pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        constraints = parse_constraints(root / "requirements-ci-constraints.txt")
        locks = {path.name: parse_lockfile(path) for path in sorted(root.glob("requirements*.lock"))}
    except (OSError, ValueError) as exc:
        return [str(exc)]
    errors = [
        f"{name}: contains no locked package==version entries" for name, rows in locks.items() if not rows
    ]
    errors.extend(_check_build_and_constraints(pyproject, constraints, locks))
    errors.extend(_check_direct_requirements(pyproject, locks))
    errors.extend(_check_pairwise_and_precommit(root, constraints, locks))
    return errors


def _write_with_header(target: Path, header: str, compiled_body: str) -> None:
    body_lines = [line for line in compiled_body.splitlines() if not (line.startswith("#") and header)]
    while body_lines and not body_lines[0].strip():
        body_lines.pop(0)
    rendered = header + "\n".join(body_lines).rstrip("\n") + "\n"
    target.write_text(rendered, encoding="utf-8")


def _refresh_runtime(root: Path) -> None:
    if shutil.which("pip-compile") is None:
        raise RuntimeError("pip-compile is not on PATH; install pip-tools==7.7.0 in a builder venv")
    target = root / "requirements.lock"
    header = extract_header(target)
    with tempfile.NamedTemporaryFile(mode="w+", suffix=".lock", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        # pip-compile uses its prior output as constraints. An empty output
        # file would implicitly upgrade every dependency on a routine refresh.
        shutil.copyfile(target, tmp_path)
        subprocess.run(
            [
                "pip-compile",
                "--extra",
                "cloud",
                "--generate-hashes",
                "--strip-extras",
                "--no-emit-index-url",
                "--no-emit-trusted-host",
                "--no-annotate",
                "--no-header",
                "--output-file",
                str(tmp_path),
                str(root / "pyproject.toml"),
            ],
            cwd=root,
            check=True,
        )
        _write_with_header(target, header, tmp_path.read_text(encoding="utf-8"))
    finally:
        tmp_path.unlink(missing_ok=True)


def _refresh_docs(root: Path) -> None:
    if shutil.which("pip-compile") is None:
        raise RuntimeError("pip-compile is not on PATH; install pip-tools==7.7.0 in a builder venv")
    target = root / "requirements-docs.lock"
    header = extract_header(target)
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    docs_reqs: list[str] = pyproject["project"]["optional-dependencies"]["docs"]
    existing = parse_lockfile(target)
    pinned_lines: list[str] = []
    for req in docs_reqs:
        match = _REQ_SPLIT_RE.match(req.strip())
        if match is None:
            continue
        pkg_with_extra = req.split(">=", 1)[0].split("==", 1)[0].split("<", 1)[0].strip()
        norm = normalize_package_name(match.group(1))
        floor_match = re.search(r">=\s*([0-9][0-9A-Za-z.]*)", match.group(2))
        locked_ver = existing[norm].version if norm in existing else None
        floor_ver = floor_match.group(1) if floor_match is not None else locked_ver
        chosen = (
            floor_ver
            if floor_ver is not None
            and (locked_ver is None or _version_key(floor_ver) > _version_key(locked_ver))
            else locked_ver
        )
        if chosen is None:
            raise RuntimeError(f"cannot determine target version for docs requirement {req!r}")
        pinned_lines.append(f"{pkg_with_extra}=={chosen}")
    with tempfile.TemporaryDirectory() as tmp_dir:
        docs_in = Path(tmp_dir) / "requirements-docs.in"
        out_path = Path(tmp_dir) / "requirements-docs.lock"
        shutil.copyfile(target, out_path)
        docs_in.write_text("\n".join(pinned_lines) + "\n", encoding="utf-8")
        subprocess.run(
            [
                "pip-compile",
                "--generate-hashes",
                "--strip-extras",
                "--no-emit-index-url",
                "--no-emit-trusted-host",
                "--no-annotate",
                "--no-header",
                "--constraint",
                str(root / "requirements-ci.lock"),
                "--constraint",
                str(root / "requirements.lock"),
                "--constraint",
                str(root / "requirements-build.lock"),
                "--output-file",
                str(out_path),
                str(docs_in),
            ],
            cwd=root,
            check=True,
        )
        _write_with_header(target, header, out_path.read_text(encoding="utf-8"))


def refresh_lockfiles(which: str, root: Path = ROOT) -> None:
    """Refresh one or all compiled lockfiles in dependency order while preserving headers."""
    root = root.resolve()
    inputs = ("pyproject.toml", "requirements-ci-constraints.txt", ".pre-commit-config.yaml")
    names = (*inputs, *(path.name for path in sorted(root.glob("requirements*.lock"))))
    # Resolve against private copies. A failed compiler or parity check leaves
    # the input files untouched, including on the second or third step of "all".
    with tempfile.TemporaryDirectory(dir=root) as directory:
        staged = Path(directory)
        for name in names:
            if (root / name).is_symlink():
                raise ValueError(f"refusing to refresh a symlink: {name}")
            shutil.copy2(root / name, staged / name)
        if which in {"runtime", "all"}:
            _refresh_runtime(staged)
        if which in {"ci", "all"}:
            # Reuse the existing reviewed resolver, hash, marker and hook checks.
            refresh_ci_lock.refresh(staged, write=True)
        if which in {"docs", "all"}:
            _refresh_docs(staged)
        errors = check_lockfiles(staged)
        if errors:
            raise ValueError("\n".join(errors))
        for name in (*COMBINED_LOCKS, ".pre-commit-config.yaml"):
            source, target = staged / name, root / name
            if source.read_bytes() != target.read_bytes():
                source.replace(target)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tools.lockfiles",
        description="Verify hash-locked dependency parity or refresh compiled lockfiles with headers intact.",
    )
    sub = parser.add_subparsers(dest="command")
    check_p = sub.add_parser("check", help="Check parity across pyproject.toml, constraints, and hash locks.")
    check_p.add_argument("--root", type=Path, default=ROOT, help="Repository root to inspect.")

    refresh_p = sub.add_parser("refresh", help="Regenerate compiled hash locks while preserving headers.")
    refresh_p.add_argument(
        "--lock",
        choices=("all", "runtime", "ci", "docs"),
        default="ci",
        help="Which compiled lockfile(s) to refresh (default: ci).",
    )
    refresh_p.add_argument("--root", type=Path, default=ROOT, help="Repository root to update.")

    args = parser.parse_args(["check"] if argv is None and len(sys.argv) == 1 else argv)
    command = args.command or "check"
    root: Path = args.root
    if command == "refresh":
        try:
            refresh_lockfiles(args.lock, root=root)
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
            print(f"lockfiles refresh failed: {exc}", file=sys.stderr)
            return 2

    errors = check_lockfiles(root)
    if errors:
        print(f"lockfiles check failed ({len(errors)} drift issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("lockfiles: all hash locks, constraints, and hook pins are in sync.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
