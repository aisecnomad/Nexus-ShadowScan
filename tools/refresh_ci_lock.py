"""Refresh existing CI pins with the reviewed uv version. Print a diff unless --write is set."""

from __future__ import annotations

import argparse
import difflib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CI = "requirements-ci.lock"
BUILD = "requirements-build.lock"
DOCS = "requirements-docs.lock"
HOOKS = ".pre-commit-config.yaml"
INPUT = "requirements-ci-constraints.txt"
# One exact version and one or more SHA-256 hashes. Preserve each lock's own
# marker (colorama, for example, has different scopes in CI and docs).
ENTRY = re.compile(
    r"^(?P<name>[\w.-]+)==(?P<version>[\w.+!-]+)(?P<marker>[^\\\n]*)"
    r"(?P<hashes>(?: \\\n    --hash=sha256:[a-f0-9]{64})+)$",
    re.MULTILINE,
)


def _name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def _entries(text: str) -> dict[str, re.Match[str]]:
    rows = {_name(m["name"]): m for m in ENTRY.finditer(text)}
    residue = ENTRY.sub("", text)
    if not rows or any(line and not line.startswith("#") for line in residue.splitlines()):
        raise ValueError("expected exact versions with SHA-256 hashes")
    if len(rows) != sum(1 for _ in ENTRY.finditer(text)):
        raise ValueError("multiple entries for a package require manual review")
    return rows


def _compile(root: Path, ci: str, build: str) -> str:
    version = re.search(r"Generated universally with uv ([\d.]+) ", ci)
    installed = subprocess.check_output(["uv", "--version"], text=True).split()
    if not version or installed[:2] != ["uv", version[1]]:
        raise ValueError(f"use the uv version recorded in {CI}")
    # packaging is reviewed in INPUT and mirrored into BUILD. Feeding its stale
    # build pin back to uv would make a version bump impossible to resolve.
    constraints = "\n".join(m[0] for name, m in _entries(build).items() if name != "packaging")
    command = (
        "uv pip compile pyproject.toml --extra dev --universal --generate-hashes "
        "--no-build --no-config --no-emit-index-url --no-annotate --no-header "
        f"-c {INPUT} -c requirements.lock -c -"
    )
    return subprocess.check_output(command.split(), cwd=root, text=True, input=constraints + "\n")


def _reviewed(root: Path) -> dict[str, str]:
    reviewed = {}
    for line in (root / INPUT).read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        pin = re.fullmatch(r"([\w.-]+)==([\w.+!-]+)(?: ; .+)?", line)
        if not pin or _name(pin[1]) in reviewed:
            raise ValueError(f"expected unique exact pins in {INPUT}")
        reviewed[_name(pin[1])] = pin[2]
    if not {"packaging", "types-pyyaml", "types-requests", "ruff", "mypy"} <= reviewed.keys():
        raise ValueError(f"missing shared pin in {INPUT}")
    return reviewed


def _hooks(hooks: str, reviewed: dict[str, str]) -> str:
    for tool, repo in (("ruff", "ruff-pre-commit"), ("mypy", "mirrors-mypy")):
        rev = re.search(rf"/{repo}\n    rev: [0-9a-f]{{40}} # v(\S+)", hooks)
        if not rev or rev[1] != reviewed[tool]:
            raise ValueError(f"verify and pin the {repo} commit and version in {HOOKS} first")
    for stub in ("types-PyYAML", "types-requests"):
        hooks, count = re.subn(rf"(?m)^([ ]*- {stub}==)[^\s]+$", rf"\g<1>{reviewed[_name(stub)]}", hooks)
        if count != 1:
            raise ValueError(f"expected one mypy hook pin for {stub}")
    return hooks


def _updates(root: Path, old: dict[str, str]) -> dict[str, str]:
    reviewed = _reviewed(root)
    result = {HOOKS: _hooks(old[HOOKS], reviewed)}
    before = _entries(old[CI])
    after = _entries(_compile(root, old[CI], old[BUILD]))
    if before.keys() != after.keys() or not reviewed.keys() <= after.keys():
        raise ValueError("dependency set changed, review the full lock manually")
    for name, row in after.items():
        previous = before[name]
        if row["version"] != reviewed.get(name, previous["version"]) or row["marker"] != previous["marker"]:
            raise ValueError(f"unreviewed version or marker change for {name}")
        if row["version"] == previous["version"] and row["hashes"] != previous["hashes"]:
            raise ValueError(f"hashes changed for unchanged {name}=={row['version']}, review manually")

    def align(m: re.Match[str]) -> str:
        name = _name(m["name"])
        if name not in reviewed or m["version"] == reviewed[name]:
            return m[0]
        return f"{m['name']}=={reviewed[name]}{m['marker']}{after[name]['hashes']}"

    for filename in (CI, BUILD, DOCS):
        _entries(old[filename])
        result[filename] = ENTRY.sub(align, old[filename])
    return result


def refresh(root: Path, *, write: bool) -> int:
    files = (CI, BUILD, DOCS, HOOKS)
    if any((root / name).is_symlink() for name in files):
        raise ValueError("refusing to update a symlink")
    old = {name: (root / name).read_text(encoding="utf-8") for name in files}
    proposed = _updates(root, old)
    changed = [name for name in files if old[name] != proposed[name]]
    if not write:
        for name in changed:
            sys.stdout.writelines(
                difflib.unified_diff(
                    old[name].splitlines(True), proposed[name].splitlines(True), f"a/{name}", f"b/{name}"
                )
            )
        return int(bool(changed))
    if not changed:
        return 0
    with tempfile.TemporaryDirectory(dir=root) as directory:
        for name in changed:
            (Path(directory) / name).write_text(proposed[name], encoding="utf-8")
        for name in changed:
            (Path(directory) / name).replace(root / name)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="apply the proposed lock and stub changes")
    args = parser.parse_args()
    try:
        return refresh(ROOT, write=args.write)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Cannot refresh CI lock: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
