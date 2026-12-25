"""The code scanner's tree walk: bounded, non-recursive, never following a link.

``TreeWalker`` is the walk collaborator of ``FilesystemConnector`` (ADR-005): it
opens a scan root, applies exclusions and ``include``, lists the files to analyze,
schedules them against the connector deadline and accounts, fail closed, for
every entry it does not cover. Below it: a walk budget that charges every
retained or probed entry against ``max_entries`` and the scan deadline,
project-root marker detection, an iterative ``os.walk`` replacement that never
follows links, and report-safe name handling for paths that are not valid UTF-8.
Path predicates, MCP byte checks and coverage-gap accounting live in
``walk_rules.py`` and are re-exported here.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
import tomllib
from collections.abc import Callable, Generator, Iterable, Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, cast

from shadowscan.connectors.base import ConnectorContext, ConnectorError
from shadowscan.connectors.code.lockfiles import LOCKFILE_NAMES
from shadowscan.connectors.code.manifests import is_manifest_name
from shadowscan.connectors.code.model_artifacts import ARTIFACT_SUFFIXES
from shadowscan.connectors.code.path_context import _is_test_path
from shadowscan.connectors.code.semantic_config import is_agent_config_path
from shadowscan.connectors.code.walk_rules import (
    _AGENT_DEFINITION_DIRS,
    _ANY_FILE_NAME,
    _CLIENT_SETTINGS_FILES,
    _CODING_AGENT_DOC_NAMES,
    _DOCUMENTATION_EXTENSIONS,
    _GLOB_CHARACTERS,
    _IGNORED_STAT_ERRNOS,
    _LOCKFILE_MANIFESTS,
    _MAX_ALIAS_ENTRIES,
    _MAX_NON_REGULAR_NOTES,
    _MCP_STRUCTURE_SUFFIXES,
    _NEVER_READ_SUFFIXES,
    _ROOT_OPEN_REASONS,
    _STOP,
    DEADLINE_MARGIN_FRACTION,
    DEADLINE_MARGIN_MIN_SECONDS,
    DEFAULT_EXCLUDES,
    DEFAULT_MAX_WALK_ENTRIES,
    DEFAULT_OVERSIZE_SKIP_GLOBS,
    DISCLOSED_DEFAULT_EXCLUDES,
    ENUMERATION_DEADLINE_SHARE,
    LOCK_FILES,
    MCP_CONFIG_NAMES,
    POST_WALK_RESERVE_FRACTION,
    PROJECT_ROOT_MARKERS,
    SCAN_TIMEOUT_BAND_HEADROOM_BYTES,
    SCAN_TIMEOUT_CAP_SECONDS,
    SCAN_TIMEOUT_STEP_BYTES,
    TEXT_CONFIG_EXTENSIONS,
    VCS_METADATA_EXCLUDES,
    _AgentGlobs,
    _analyzed_by_name,
    _below_root,
    _echo_name,
    _exception_name,
    _file_failure_reason,
    _guessed_mcp_name,
    _holds_file,
    _is_coding_agent_doc,
    _link_lookup_failed,
    _link_names_one_file,
    _link_target_kind,
    _may_declare_mcp,
    _nearest_root,
    _never_read_by_name,
    _note_unread_settings,
    _object_identity,
    _on_glob_directory,
    _report_name,
    _resolved_link_target,
    _root_open_failure,
    _same_object,
    _special_file_kind,
    _WalkAccounting,
    _WalkBudget,
    _WalkCounters,
    _WalkLimitError,
    enumeration_deadline,
    scan_timeout_for_size,
)
from shadowscan.connectors.posture import posture_client, settings_paths_at
from shadowscan.signatures.matcher import SOURCE_EXTENSIONS, WALL_BUDGET_FACTOR
from shadowscan.utils.files import open_confined_directory, open_confined_file, read_policy_text
from shadowscan.utils.git import MAX_GITMODULES_BYTES, declared_submodule_paths, read_gitlink_paths

if TYPE_CHECKING:  # filesystem imports this module
    from shadowscan.connectors.code.filesystem import _ScanState

__all__ = [
    "DEADLINE_MARGIN_FRACTION",
    "DEADLINE_MARGIN_MIN_SECONDS",
    "DEFAULT_EXCLUDES",
    "DEFAULT_MAX_WALK_ENTRIES",
    "DEFAULT_OVERSIZE_SKIP_GLOBS",
    "DISCLOSED_DEFAULT_EXCLUDES",
    "ENUMERATION_DEADLINE_SHARE",
    "LOCK_FILES",
    "MAX_ALIAS_FILES",
    "MCP_CONFIG_NAMES",
    "POST_WALK_RESERVE_FRACTION",
    "POST_WALK_SECONDS_PER_FILE",
    "PROJECT_ROOT_MARKERS",
    "SCAN_TIMEOUT_BAND_HEADROOM_BYTES",
    "SCAN_TIMEOUT_CAP_SECONDS",
    "SCAN_TIMEOUT_STEP_BYTES",
    "TEXT_CONFIG_EXTENSIONS",
    "TreeWalker",
    "VCS_METADATA_EXCLUDES",
    "_AGENT_DEFINITION_DIRS",
    "_ANY_FILE_NAME",
    "_CODING_AGENT_DOC_NAMES",
    "_DOCUMENTATION_EXTENSIONS",
    "_IGNORED_STAT_ERRNOS",
    "_LOCKFILE_MANIFESTS",
    "_MAX_NON_REGULAR_NOTES",
    "_MCP_STRUCTURE_SUFFIXES",
    "_NEVER_READ_SUFFIXES",
    "_ROOT_OPEN_REASONS",
    "_WalkBudget",
    "_WalkCounters",
    "_WalkLimitError",
    "_analyzed_by_name",
    "_below_root",
    "_check_enumeration_time",
    "_exception_name",
    "_file_failure_reason",
    "_guessed_mcp_name",
    "_holds_file",
    "_is_coding_agent_doc",
    "_link_names_one_file",
    "_marks_deployable_project",
    "_marks_project",
    "_may_declare_mcp",
    "_nearest_root",
    "_never_read_by_name",
    "_note_unread_settings",
    "_object_identity",
    "_packaging_setup_script",
    "_project_root",
    "_report_name",
    "_resolved_link_target",
    "_root_open_failure",
    "_same_object",
    "_scan_priority",
    "_special_file_kind",
    "_walk_directories",
    "deadline_margin",
    "enumeration_deadline",
    "isolated",
    "scan_timeout_for_size",
]

# `setup.py` is also an ordinary module name (a package's `tracing/setup.py`,
# a web app's `controllers/setup.py`). It marks a project only when it builds
# a package; anything that cannot be read keeps the historical marker.
_SETUP_SCRIPT_MAX_BYTES = 256 * 1024
_PACKAGING_SETUP = re.compile(rb"\b(?:setuptools|distutils|skbuild)\b|(?<!def )(?<![.\w])setup\s*\(")


def _packaging_setup_script(path: Path) -> bool:
    try:
        with open_confined_file(path, label="setup.py") as (stream, _):
            head = stream.read(_SETUP_SCRIPT_MAX_BYTES)
    except (OSError, ValueError):
        return True
    return _PACKAGING_SETUP.search(head) is not None


def _marks_project(directory: Path, names: Iterable[str]) -> bool:
    """True when ``names`` in ``directory`` include a project manifest."""
    return any(
        name in PROJECT_ROOT_MARKERS and (name != "setup.py" or _packaging_setup_script(directory / name))
        for name in names
    )


# Template syntax in a path segment: cookiecutter and copier (``{{cookiecutter.slug}}``,
# ``{% if x %}``) and shell-style (``${name}``) placeholders a generator fills in.
_TEMPLATE_SYNTAX = re.compile(r"\{\{|\{%|\$\{")
# A manifest larger than this is not read to tell whether it parses: it counts as one.
_MANIFEST_PROBE_BYTES = 1024 * 1024
_JSON_MANIFESTS = frozenset({"package.json", "composer.json"})
_TOML_MANIFESTS = frozenset({"pyproject.toml", "Cargo.toml", "Pipfile"})


def _refuse_constant(value: str) -> float:
    raise ValueError(f"JSON constant {value} is not a manifest value")


def _manifest_parses(path: Path, name: str) -> bool:
    """Whether the manifest ``name`` at ``path`` parses as its tool reads it.

    Only JSON and TOML manifests are checked; any other, or one that cannot be
    read or is over the probe size, counts as parsing. A JSON manifest is read
    as npm and Composer read it: a repeated key is accepted (the last counts),
    ``NaN`` and ``Infinity`` are not. Whether the scanner's own analysis accepts
    it is another question; it reads manifests strictly and records a gap.
    """
    if name not in _JSON_MANIFESTS and name not in _TOML_MANIFESTS:
        return name != "setup.py" or _packaging_setup_script(path)
    try:
        with open_confined_file(path, label=name) as (stream, _):
            data = stream.read(_MANIFEST_PROBE_BYTES + 1)
    except (OSError, ValueError):
        return True
    if len(data) > _MANIFEST_PROBE_BYTES:
        return True
    try:
        text = data.decode("utf-8-sig")
        if name in _JSON_MANIFESTS:
            document = json.loads(text, parse_constant=_refuse_constant)
        else:
            document = tomllib.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):  # TOMLDecodeError is a ValueError
        return False
    return not _templated_project_name(document)


def _templated_project_name(document: object) -> bool:
    """Whether a parsed manifest names its project with template syntax (``name = "{{folder_name}}"``).

    No package index or build backend accepts such a name, so the manifest is a
    generator's template rendered elsewhere, as one that does not parse is.
    """
    if not isinstance(document, dict):
        return False
    names = [document.get("name")]
    for table, key in (("project", "name"), ("package", "name")):
        section = document.get(table)
        if isinstance(section, dict):
            names.append(section.get(key))
    tool = document.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        names.append(poetry.get("name"))
    return any(isinstance(value, str) and _TEMPLATE_SYNTAX.search(value) for value in names)


def _marks_deployable_project(directory: Path, rel_dir: str, names: Iterable[str]) -> bool:
    """Whether the project root ``rel_dir`` that ``names`` mark is a deployable project's.

    A template's directory (template syntax in its path, as in a cookiecutter
    ``{{cookiecutter.slug}}/pyproject.toml``) is not, nor is one none of whose
    manifests parses (a templated ``package.json``): the ``ci`` profile judges
    the documentation and example paths in it below the project around it.
    """
    if _TEMPLATE_SYNTAX.search(rel_dir):
        return False
    return any(_manifest_parses(directory / name, name) for name in names if name in PROJECT_ROOT_MARKERS)


# Files one root's walk reads a second time at link paths (``_alias_entries``). Past it a
# link that stands for agent configuration stays blinding, as it was before such links
# were read: many links to one large directory cannot multiply the walk.
MAX_ALIAS_FILES = 5_000

# Re-export binding and emission after the walk cost about 2.3 ms per scanned
# file (llama_index, uncontended): the walk keeps back twice that, capped at a
# quarter of its window so a huge tree still spends most of the deadline walking.
POST_WALK_SECONDS_PER_FILE = 0.005


def _project_root(
    root: Path,
    rel: str,
    cache: dict[str, str] | None = None,
    *,
    budget: _WalkBudget | None = None,
) -> str:
    """The project a file at ``rel`` belongs to, as ``_iter_entries`` assigns it.

    That is the deepest ancestor directory below the scan root holding a
    project marker, or ``"."``. Used for the symlink checks only; ``cache``
    remembers the answer for every directory the lookup passed through, so a
    tree planted with links costs one listing per directory, not per link.
    """
    directory = PurePosixPath(rel).parent.as_posix()
    if cache is not None and directory in cache:
        return cache[directory]
    passed: list[str] = []
    result = "."
    budget = budget or _WalkBudget()
    for parent in PurePosixPath(rel).parents:
        ancestor = parent.as_posix()
        if ancestor == ".":
            break
        passed.append(ancestor)
        try:
            budget.check()
            names = []
            with os.scandir(root / ancestor) as entries:
                for entry in entries:
                    budget.count_entry()
                    names.append(entry.name)
        except OSError:
            continue
        if _marks_project(root / ancestor, names):
            result = ancestor
            break
    if cache is not None:
        # Every directory between the file and its project root (or the scan
        # root) shares the answer: no marker was found below the result.
        for ancestor in passed:
            cache.setdefault(ancestor, result)
    return result


def _walk_directories(
    top: Path, onerror: Callable[[OSError], None], *, budget: _WalkBudget | None = None
) -> Iterator[tuple[str, list[str], list[str]]]:
    """Walk ``top`` top-down like ``os.walk(top, followlinks=False, onerror=onerror)``, without recursion.

    ``os.walk`` recurses before Python 3.12, so a tree about a thousand directories
    deep ends in a RecursionError that discards every finding. This keeps its
    contract: a directory is yielded before its children, a link to a directory is
    listed in ``dirnames`` but never entered, the caller may prune or reorder
    ``dirnames`` in place, and a directory that cannot be listed is passed to
    ``onerror`` and skipped. Every name is charged before retention, including
    names the caller later excludes. The shared budget also checks cancellation
    and deadlines, and bounds auxiliary coverage probes.
    """
    stack = [os.fspath(top)]
    budget = budget or _WalkBudget()
    while stack:
        budget.check()
        current = stack.pop()
        dirs: list[str] = []
        files: list[str] = []
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    budget.count_entry()
                    try:
                        is_dir = entry.is_dir()
                    except OSError:
                        is_dir = False
                    (dirs if is_dir else files).append(entry.name)
        except OSError as error:
            onerror(error)
            continue
        yield current, dirs, files
        for name in reversed(dirs):
            budget.check()
            child = os.path.join(current, name)
            if not os.path.islink(child):
                stack.append(child)


def _scan_priority(rel: str, name: str) -> int:
    """Deadline-ordering rank: the highest-signal files are scanned first.

    Dependency manifests, MCP configurations and coding-agent configuration
    files establish what a repository integrates with at a fraction of the
    cost of source analysis, so a connector deadline must never spend its
    budget on alphabetically-earlier source files instead. Configuration and
    data files (flow exports, IaC) come second; source files come last.
    """
    if is_manifest_name(name) or name in MCP_CONFIG_NAMES or is_agent_config_path(rel):
        return 0
    if Path(name).suffix.lower() in SOURCE_EXTENSIONS:
        return 2
    return 1


def deadline_margin(remaining: float, read: int = 0) -> float:
    """Return the safety margin kept before a connector deadline.

    Five percent of the budget that remained when the walk started, and at
    least 250 ms, covers the engine's own sanitization before it compares
    completion to the deadline. Re-export binding and finding emission grow
    with the files the walk ``read`` (not the never-read images and oversize
    files it only examined), so the margin also reserves
    ``POST_WALK_SECONDS_PER_FILE`` for each, up to ``POST_WALK_RESERVE_FRACTION``
    of ``remaining``: a result that arrives after the deadline loses the walk's
    accounting ("after N of M files") to the engine's cut.
    """
    reserve = min(POST_WALK_SECONDS_PER_FILE * read, POST_WALK_RESERVE_FRACTION * remaining)
    return max(DEADLINE_MARGIN_MIN_SECONDS, DEADLINE_MARGIN_FRACTION * remaining, reserve)


def _check_enumeration_time(walk: _WalkCounters) -> None:
    """Stop listing at ``walk.enumerate_until``; the entries listed so far are still scanned."""
    if walk.enumerate_until is not None and time.monotonic() >= walk.enumerate_until:
        raise _WalkLimitError(f"connector deadline: listing stopped after {walk.examined} entries")


@contextmanager
def isolated(
    walker: TreeWalker,
    rel: str,
    analysis: str,
    reason: Callable[[Exception], str] = _exception_name,
    *,
    by_content: Callable[[], bool] | None = None,
) -> Iterator[None]:
    """Contain a failure while analyzing ``rel`` to one diagnostic so other findings survive.

    A ConnectorError always propagates: cancellation or an exhausted
    deadline ends the walk and must not become one "incomplete" error per
    file, project or finding.

    ``by_content`` says, once a failure is recorded, whether the file is an
    MCP configuration by its content (``TreeWalker._mcp_by_content``): its gap
    then has full weight and the ``ci`` profile never declares it, as it never
    declares agent configuration by its name (``_declared_omission``).
    """
    try:
        yield
    except ConnectorError:
        raise
    except Exception as exc:  # noqa: BLE001 - isolate hostile input and retain other findings
        walker._gap(
            rel,
            f"code.filesystem: {rel}: {analysis} incomplete ({reason(exc)})",
            error=True,
            full_weight=by_content is not None and by_content(),
        )


class TreeWalker(_WalkAccounting):
    """Walks one scan root at a time and accounts for what it does not cover (ADR-005).

    The filesystem connector's walk collaborator. ``walk`` opens the root, lists every
    file to analyze without following a link (``_iter_entries``), hands each to
    ``scan_file`` while its matching budget fits before the connector deadline
    (``_walk_entries``), and reports, fail closed, what it skipped: links, oversize and
    non-regular entries, directories it could not list, submodules, unread settings
    files and the limits it reached.
    """

    def __init__(
        self,
        ctx: ConnectorContext,
        *,
        max_file_size: int,
        max_files: int,
        max_entries: int,
        max_notebook_size: int,
        scan_timeout: float,
        oversize_skip_globs: list[str],
        scan_secrets: bool,
        inspect_model_artifacts: bool,
        model_metadata_bytes: int,
        use_git: bool,
        strict_coverage: bool,
        include_tests: bool,
        default_excludes: bool,
        exclude_names: set[str],
        explicit_exclude_names: frozenset[str],
        exclude_globs: list[str],
        include_paths: frozenset[str],
        root_prefix: Callable[[str], str],
        profile: str,
        zero_budget: bool,
    ) -> None:
        self.ctx = ctx
        self.index = ctx.index
        self.max_file_size = max_file_size
        self.max_files = max_files
        self.max_entries = max_entries
        self.max_notebook_size = max_notebook_size
        self.scan_timeout = scan_timeout
        self.oversize_skip_globs = oversize_skip_globs
        self.scan_secrets = scan_secrets
        self.inspect_model_artifacts = inspect_model_artifacts
        self.model_metadata_bytes = model_metadata_bytes
        self.use_git = use_git
        self.strict_coverage = strict_coverage
        self.include_tests = include_tests
        self.default_excludes = default_excludes
        self.exclude_names = exclude_names
        self._explicit_exclude_names = explicit_exclude_names
        self.exclude_globs = exclude_globs
        self.include_paths = include_paths
        # The coverage profile (``default`` or ``ci``) and whether the gap budget is 0, which with
        # strict_coverage makes the accounting strict (see ``_strict_accounting``).
        self.profile = profile
        self._zero_budget = zero_budget
        # Names the scan root in a diagnostic when the connector scans several roots
        # (``FilesystemConnector._root_prefix``, which reads the connector's configuration).
        self._root_prefix = root_prefix
        # Default-excluded directory names the current walk skipped, with counts.
        self._default_skipped: dict[str, int] = {}
        # Files that were read but not as clean text, by what was done to them (see ``note_file``).
        self._file_notes: dict[str, list[str]] = {}
        # Defects in content no client reads as written: path -> (kind of defect, why) (``budget_defects``).
        self._budgeted_defects: dict[str, tuple[str, str]] = {}
        # Files whose text holds Jinja placeholders or tags (``note_template_syntax``).
        self._template_syntax: set[str] = set()
        self._symlink_warnings: set[Path] = set()
        self._declared_link_notes: set[Path] = set()
        self._blinding_link_notes: set[Path] = set()
        self._configuration_link_notes: set[Path] = set()
        self._alias_link_notes: set[Path] = set()
        self._agent_directories: _AgentGlobs | None = None
        # Whether the file under analysis is an MCP configuration by its content,
        # once _detect_mcp has decided it; None before (_mcp_by_content).
        self._content_mcp: bool | None = None
        # Files of the current root's walk -> the project root it assigned them,
        # which decides whether the ci profile declares a gap there (``_declared_omission``).
        self._entry_projects: dict[str, str] = {}
        # Files the current root's walk reads at a link path -> their real path (``_alias_entry``),
        # and the path first charged a partial gap for each real file (``_ledger_gap``).
        self._alias_real: dict[str, str] = {}
        self._charged_gaps: dict[tuple[str, str, bool], str] = {}
        # Project roots of the current root's walk that are not deployable projects (a template's,
        # or one whose manifests do not parse) -> the root the ci profile judges paths in them by.
        self._declaring_roots: dict[str, str] = {}
        # Supported lockfiles of the current root's walk -> whether their own
        # manifest sits beside them (see lockfile_gap).
        self._lockfile_governed: dict[str, bool] = {}
        # (project root, path) of settings files the walk skipped (a link gap or a non-regular entry).
        self._unread_settings: list[tuple[str, str]] = []
        # Whether the listing of the root being scanned is incomplete: the connector sets it for
        # every root from a remote API listing (``tree_listing_incomplete``), and the walk sets it
        # when max_files, max_entries, the deadline or a directory it could not list stopped it.
        # Reset for every root, so one root's truncation never weakens another's gates.
        self.root_listing_incomplete = False
        self._checked_submodules: set[tuple[Path, str]] = set()
        self._gitlink_roots: set[Path] = set()
        # Oversize files under test paths skipped with a warning (include_tests false).
        self.skipped_oversize_test_fixtures = 0

    def _link_target_is_scanned(
        self, rel: str, target: Path, root: Path, walk: _WalkCounters | None = None
    ) -> bool:
        """Whether skipping the (never followed) link at ``rel`` loses no coverage.

        Coverage is kept when nothing would ever be read at the alias path, or
        when the real target is walked and analyzed with the same semantics the
        alias path would have had: same project, same test classification, same
        source type and no file-name signal that only the alias name carries.
        Directory links, links into excluded, unselected (outside ``include``)
        or unread content and config or document aliases (whose parsing can
        depend on their path) are gaps. A coding-agent instruction document
        linked to another one is the exception: the target keeps the alias's
        project and test classification.
        """
        relative = target.relative_to(root)
        target_rel = relative.as_posix()
        budget = walk.budget if walk is not None else None
        if target.is_dir():
            # A directory alias changes every descendant's path. Even an
            # included target cannot prove that path-based signals at the
            # alias were assessed without walking the link (which we forbid).
            return False
        link_name = PurePosixPath(rel).name
        link_ext = Path(link_name).suffix.lower()
        alias_signals = {(m.signature.id, id(m.signal)) for m in self.index.match_file(rel)}
        link_read = bool(alias_signals) or _analyzed_by_name(link_name) or self.model_artifact_name(link_name)
        if _never_read_by_name(link_name) or not link_read:
            # The walker would skip this name silently even as a regular
            # file, whatever it points at: the alias hides nothing.
            return True
        # An include walk never reaches a target outside the selected paths,
        # however equivalent the alias is.
        if not self._file_scanned_at_real_path(target, root):
            return False
        # Coding-agent instruction aliases (CLAUDE.md -> AGENTS.md) are the
        # same document family. The real file is scanned and the alias hides no
        # second agent definition, so the alias-only file-name signal is not a
        # gap. Project ownership and test classification must still match.
        if _is_coding_agent_doc(link_name) and _is_coding_agent_doc(target.name):
            return _project_root(root, rel, budget=budget) == _project_root(
                root, target_rel, budget=budget
            ) and _is_test_path(rel) == _is_test_path(target_rel)
        # Only source and model-artifact aliases are equivalent without opening
        # the link: config and document parsing can depend on the file name and
        # directory. A model artifact with an artifact suffix is inspected by
        # that suffix and its content alone, so an alias such as latest.gguf to
        # a scanned model-q4.gguf hides nothing.
        same_kind = link_ext in SOURCE_EXTENSIONS or (
            link_ext in ARTIFACT_SUFFIXES
            and self.model_artifact_name(link_name)
            and not _analyzed_by_name(link_name)
        )
        if not same_kind or Path(target.name).suffix.lower() != link_ext:
            return False
        # The real path must keep the alias's project ownership and evidence
        # weight; another project or a test directory would change both.
        cache = walk.project_roots if walk is not None else None
        if _project_root(root, rel, cache, budget=budget) != _project_root(
            root, target_rel, cache, budget=budget
        ) or _is_test_path(rel) != _is_test_path(target_rel):
            return False
        # File-name signatures can apply to the alias but not the real file.
        target_signals = {(m.signature.id, id(m.signal)) for m in self.index.match_file(target_rel)}
        return alias_signals <= target_signals

    def check_gitlink_coverage(self, root: Path) -> None:
        """Check committed gitlinks where Git is authorized: a clone or use_git=True.

        Default local scans never invoke Git, and instead inspect declarations
        as the walk reaches .gitmodules. Gitlinks lacking that declaration
        require clone mode or the existing local metadata opt-in to discover.
        """
        if root in self._gitlink_roots:
            return
        self._gitlink_roots.add(root)
        self.ctx.check_deadline()
        remaining = self.ctx.deadline - time.monotonic() if self.ctx.deadline is not None else 10.0
        diagnostics: list[str] = []
        paths = read_gitlink_paths(root, timeout=remaining, diagnostics=diagnostics)
        self.ctx.check_deadline()
        if paths is None:
            reason = f" ({diagnostics[0]})" if diagnostics else ""
            self._submodule_gap(f"could not inventory gitlinks safely; submodule coverage unknown{reason}")
            return
        self._check_submodule_paths(root, paths)

    def _submodule_gap(self, message: str) -> None:
        if self.strict_coverage:
            self.ctx.error(f"code.filesystem: {message}")
        else:
            self.ctx.warn(f"code.filesystem: {message}")

    def _check_submodule_paths(self, root: Path, paths: Iterable[str]) -> None:
        """Missing/empty modules are gaps; operator-excluded paths remain out of scope.

        Each directory component is opened without following symlinks. We only
        test materialization here; the ordinary bounded walker scans its files.
        A nonempty directory is not proof of a complete or authentic checkout.
        """
        for rel in paths:
            self.ctx.check_deadline()
            parts = PurePosixPath(rel).parts
            if any(
                self._excluded(PurePosixPath(*parts[:depth]).as_posix(), name)
                for depth, name in enumerate(parts, 1)
            ):
                continue
            key = (root, rel)
            if key in self._checked_submodules:
                continue
            self._checked_submodules.add(key)
            materialized = False
            try:
                anchor = open_confined_directory(root / rel)
                try:
                    # The confined anchor may be O_PATH, which cannot enumerate.
                    directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=anchor)
                finally:
                    os.close(anchor)
                try:
                    with os.scandir(directory) as entries:
                        materialized = any(entry.name != ".git" for entry in entries)
                finally:
                    os.close(directory)
            except (OSError, ValueError):
                pass  # Unreadable or unsafe: materialized stays False and the gap is reported below.
            if not materialized:
                self._submodule_gap(
                    f"submodule {rel}: checkout is missing, empty or unsafe; source coverage incomplete"
                )

    def _check_submodule_declarations(self, root: Path, rel_dir: str) -> None:
        rel = ".gitmodules" if rel_dir == "." else f"{rel_dir}/.gitmodules"
        if self._excluded_file(rel) or not self.included(rel):
            return
        try:
            text = read_policy_text(root / rel, MAX_GITMODULES_BYTES)
            paths = declared_submodule_paths(text)
        except (OSError, ValueError, UnicodeError):
            self._submodule_gap(f"{rel}: cannot read submodule declarations safely; coverage unknown")
            return
        self._check_submodule_paths(root, (path if rel_dir == "." else f"{rel_dir}/{path}" for path in paths))

    def _iter_entries(self, root: Path) -> Iterator[tuple[str, Path, str, int]]:
        """Yield (relpath, path, project_root_rel, size) for every regular file to analyze.

        A file over ``max_file_size`` whose name matches ``oversize_skip_globs``
        or, while credential detection is off, whose body the technology passes
        never read (documentation) or that sits under a test path while test
        code is excluded is reported as a warning and never yielded
        (``_skipped_oversize``); the scan stays complete.
        Every other oversize file is yielded so the reader records incomplete
        coverage for analyzable files; types that the scanner never reads are
        still ignored.
        """
        # os.walk visits descendants before siblings. Keep only active project
        # ancestors, so assigning a project is amortized constant time even in
        # monorepos with thousands of sibling projects.
        roots: list[str] = ["."]
        # Files and links both count toward max_files: a link is never
        # followed, but deciding whether skipping it loses coverage costs a
        # project lookup and file-name matching. Link checks also stop at the
        # connector deadline, as file analysis does in _walk_entries, so a tree
        # planted with links cannot hold the walk past it.
        deadline = self.ctx.deadline
        walk = _WalkCounters(budget=_WalkBudget(self.max_entries, self.ctx.check_deadline))
        if deadline is not None:
            now = time.monotonic()
            margin = deadline_margin(deadline - now)
            walk.stop_at = deadline - margin
            walk.enumerate_until = enumeration_deadline(now, deadline, margin, self.scan_timeout)

        resolved_root = Path(os.path.realpath(root))

        if root.is_file():
            yield from self._single_file_entry(root, walk)
            return

        def walk_error(exc: OSError) -> None:
            self.ctx.error(f"code.filesystem: could not enumerate a directory under {root}")
            self.root_listing_incomplete = True

        # A gitfile or symlink also signals a checkout, but cannot authorize
        # reading external metadata. The checker reports that unknown coverage
        # even when this source tree produces no findings (and no enrichment).
        if self.use_git and os.path.lexists(root / ".git"):
            self.check_gitlink_coverage(root)
        # A root that starts when no file can start any more does not even
        # read its top directory.
        _check_enumeration_time(walk)
        for dirpath, dirnames, filenames in _walk_directories(root, walk_error, budget=walk.budget):
            walk.budget.check()
            _check_enumeration_time(walk)
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            rel_dir = "." if rel_dir == "." else _report_name(rel_dir)
            if ".gitmodules" in filenames:
                self._check_submodule_declarations(root, rel_dir)
            kept = self._walked_directories(root, resolved_root, dirpath, rel_dir, dirnames, walk)
            if kept is None:
                return
            dirnames[:] = kept
            proj = _nearest_root(rel_dir, roots)
            included_names = (
                name for name in filenames if self.included(name if rel_dir == "." else f"{rel_dir}/{name}")
            )
            if rel_dir != "." and _marks_project(Path(dirpath), included_names):
                roots.append(rel_dir)
                self._note_declaring_root(Path(dirpath), rel_dir, proj, filenames)
                proj = rel_dir
            for fn in sorted(filenames):
                shown = _report_name(fn)
                rel = shown if rel_dir == "." else f"{rel_dir}/{shown}"
                entry = self._file_entry(root, resolved_root, rel, Path(dirpath) / fn, proj, filenames, walk)
                if entry is _STOP:
                    return
                if entry is not None:
                    yield cast(tuple[str, Path, str, int], entry)
        yield from self._alias_entries(root, resolved_root, walk, roots)

    def _file_entry(
        self,
        root: Path,
        resolved_root: Path,
        rel: str,
        p: Path,
        proj: str,
        filenames: list[str],
        walk: _WalkCounters,
    ) -> tuple[str, Path, str, int] | object | None:
        """The entry to analyze for the file listed at ``rel`` (on disk at ``p``); None skips it.

        ``_STOP`` means the walk must stop: ``max_files`` or the deadline was reached.
        """
        walk.budget.check()
        _check_enumeration_time(walk)
        fn = p.name
        rel_dir = PurePosixPath(rel).parent.as_posix()
        if self._excluded_file(rel) or not self.included(rel):
            return None
        self._entry_projects[rel] = proj
        if fn.lower() in LOCKFILE_NAMES:
            self._lockfile_governed[rel] = self._lockfile_manifest_beside(rel_dir, fn, filenames)
        try:
            if p.is_symlink():
                gaps = walk.link_gaps
                if not self._skip_link(root, resolved_root, rel, p, walk):
                    return _STOP
                if walk.link_gaps != gaps:
                    self._unread_settings.append((proj, rel))
                return None
            info = p.stat()
        except OSError as exc:
            if exc.errno not in _IGNORED_STAT_ERRNOS:
                self.ctx.error(f"code.filesystem: could not inspect {rel}", reason="unscanned-input")
            return None
        return self._regular_entry(root, rel, p, proj, info, walk)

    def _regular_entry(
        self, root: Path, rel: str, p: Path, proj: str, info: os.stat_result, walk: _WalkCounters
    ) -> tuple[str, Path, str, int] | object | None:
        """The entry to analyze for ``rel``, found at ``p`` with ``info``; None to skip it, or ``_STOP``."""
        fn = PurePosixPath(rel).name
        if not stat.S_ISREG(info.st_mode):
            if self._analyzed_name(rel, fn):
                self._skip_non_regular(walk, root, rel, _special_file_kind(info.st_mode))
                self._unread_settings.append((proj, rel))
            return None
        if info.st_size > self.size_limit(fn) and self._skipped_oversize(rel, fn, info.st_size):
            if posture_client(rel) is not None:
                # Skipped without a coverage gap (a fixture, or a name in
                # oversize_skip_globs), but an unread settings file could still
                # loosen the approval gate its readable siblings set.
                self._unread_settings.append((proj, rel))
            return None
        if _never_read_by_name(fn):
            return None
        if not self._count_entry(walk, root):
            return _STOP
        return rel, p, proj, info.st_size

    def _alias_entries(
        self, root: Path, resolved_root: Path, walk: _WalkCounters, roots: list[str]
    ) -> Iterator[tuple[str, Path, str, int]]:
        """Yield the files of in-tree links that stand for agent configuration, each at its link path.

        AutoGPT links ``.agents/skills`` to ``../.claude/skills`` and
        ``docs/.../agents.md`` to a README: their targets are walked at their
        own paths, but a client reads them at the link path, where they are
        agent configuration. The link is never followed. Its target, resolved
        below the root (``_resolved_link_target``), is read by its real path,
        each component opened without following a link, as any file is, and
        analyzed under the link path; its findings name that path, and its
        project is the one the link path lies in (``_project_root``), as a
        regular file there would be assigned. A file link below such an alias
        is read at its own link path too; a directory link below one is judged
        as a link, never read again (``in_alias``), so a loop cannot multiply
        the walk. Every file read counts toward ``max_files`` and the walk's
        entry budget, as at its own path, and at most ``MAX_ALIAS_FILES`` are
        read at link paths: past that, and for a target that is no longer the
        object the link named, the link stays blinding.
        """
        walk.in_alias = True
        try:
            for rel, target, identity in walk.aliases:
                real = root / target.relative_to(resolved_root)
                # The walk's stack of project roots holds only its last branch by now.
                proj = _project_root(root, rel, walk.project_roots, budget=walk.budget)
                if walk.alias_files >= MAX_ALIAS_FILES:
                    self._unread_alias_gap(rel, proj, f"{MAX_ALIAS_FILES:,} files already read at link paths")
                    continue
                if not _same_object(real, target, identity):
                    self._unread_alias_gap(rel, proj, "its target changed while the walk read the tree")
                    continue
                if not real.is_dir():
                    try:
                        info = real.lstat()
                    except OSError:
                        self._gap(rel, f"code.filesystem: could not inspect {rel}", reason="unresolved-link")
                        self._unread_settings.extend((proj, path) for path in settings_paths_at(rel))
                        continue
                    self._entry_projects[rel] = proj
                    entry = self._regular_entry(root, rel, real, proj, info, walk)
                    if entry is _STOP:
                        return
                    if entry is not None:
                        yield self._alias_entry(root, cast(tuple[str, Path, str, int], entry), walk)
                    continue
                if not (yield from self._alias_directory_entries(root, resolved_root, rel, real, proj, walk)):
                    return
        finally:
            walk.in_alias = False

    def _alias_directory_entries(
        self, root: Path, resolved_root: Path, rel: str, real: Path, proj: str, walk: _WalkCounters
    ) -> Generator[tuple[str, Path, str, int], None, bool]:
        """Yield the files below directory ``real`` at the link path ``rel``; False to stop the walk.

        What an exclude leaves out at its real path stays out at the link path
        too: the operator excluded that content, wherever a link shows it.
        """

        def walk_error(exc: OSError) -> None:
            self._gap(
                rel, f"code.filesystem: could not enumerate a directory under {rel}", reason="unresolved-link"
            )

        roots = [proj]
        for dirpath, dirnames, filenames in _walk_directories(real, walk_error, budget=walk.budget):
            below = os.path.relpath(dirpath, real).replace(os.sep, "/")
            rel_dir = rel if below == "." else f"{rel}/{_report_name(below)}"
            real_dir = _report_name(os.path.relpath(dirpath, root).replace(os.sep, "/"))
            kept = self._walked_directories(root, resolved_root, dirpath, rel_dir, dirnames, walk)
            if kept is None:
                return False
            dirnames[:] = [name for name in kept if not self._excluded(f"{real_dir}/{name}", name)]
            # As the walk assigns projects (_iter_entries): the alias directory itself may be one.
            here = _nearest_root(rel_dir, roots) if rel_dir != rel else proj
            included_names = (name for name in filenames if self.included(f"{rel_dir}/{name}"))
            if _marks_project(Path(dirpath), included_names):
                roots.append(rel_dir)
                self._note_declaring_root(Path(dirpath), rel_dir, here, filenames)
                here = rel_dir
            for fn in sorted(filenames):
                if walk.alias_files >= MAX_ALIAS_FILES:
                    self._unread_alias_gap(rel, proj, f"{MAX_ALIAS_FILES:,} files already read at link paths")
                    return True
                if self._excluded_file(f"{real_dir}/{_report_name(fn)}"):
                    continue
                entry = self._file_entry(
                    root,
                    resolved_root,
                    f"{rel_dir}/{_report_name(fn)}",
                    Path(dirpath) / fn,
                    here,
                    filenames,
                    walk,
                )
                if entry is _STOP:
                    return False
                if entry is not None:
                    yield self._alias_entry(root, cast(tuple[str, Path, str, int], entry), walk)
        return True

    def _alias_entry(
        self, root: Path, entry: tuple[str, Path, str, int], walk: _WalkCounters
    ) -> tuple[str, Path, str, int]:
        """Count an entry read at a link path and remember the real path it is read from."""
        walk.alias_files += 1
        self._alias_real[entry[0]] = _report_name(os.path.relpath(entry[1], root).replace(os.sep, "/"))
        return entry

    def _unread_alias_gap(self, rel: str, proj: str, why: str) -> None:
        """Record a link that stands for agent configuration and is not read at its link path.

        A settings file a client reads there stays unread too, so it keeps the
        approval gate of project ``proj`` from looking tighter than it is.
        """
        self._unread_settings.extend((proj, path) for path in settings_paths_at(rel))
        self._ledger_gap(
            rel,
            f"code.filesystem: skipped symbolic link {rel}: not read at the link path, {why}; at the link "
            "path its files are agent configuration; coverage incomplete",
            blinding=True,
            reason="unresolved-link",
        )

    def _walked_directories(
        self,
        root: Path,
        resolved_root: Path,
        dirpath: str,
        rel_dir: str,
        dirnames: list[str],
        walk: _WalkCounters,
    ) -> list[str] | None:
        """Return the subdirectories of ``dirpath`` the walk descends into, in name order.

        None means the walk must stop: a directory link reached ``max_files``
        or the connector deadline (see ``_skip_link``). Directory-link checks
        are listing work, so they also stop at ``walk.enumerate_until``.
        """
        kept = []
        for name in sorted(dirnames):
            walk.budget.check()
            _check_enumeration_time(walk)
            shown = _report_name(name)
            rel = shown if rel_dir == "." else f"{rel_dir}/{shown}"
            path = Path(dirpath) / name
            if not self._leads_to_include(rel):
                continue
            if self._excluded(rel, name):
                if self._disclosed_default_exclusion(rel, name) and _holds_file(path, walk.budget):
                    self._default_skipped[name] = self._default_skipped.get(name, 0) + 1
                continue
            try:
                if path.is_symlink():
                    if not self.included(rel) and not self._include_behind_link(path, rel):
                        # The link only lies on the way to selected paths, and
                        # none of them exists through it: nothing is lost.
                        continue
                    if not self._skip_link(root, resolved_root, rel, path, walk):
                        return None
                    continue
            except OSError:
                self.ctx.error(f"code.filesystem: could not inspect {rel}", reason="unscanned-input")
                continue
            if name in MCP_CONFIG_NAMES:
                # The walk descends into it, but no client reads a directory
                # as the configuration file its name implies. A file-signature
                # glob is not such a name: ``.roo/**`` or ``.clinerules`` also
                # match directories that their clients read as directories.
                self._skip_non_regular(walk, root, rel, "directory")
            kept.append(name)
        return kept

    def _skip_non_regular(self, walk: _WalkCounters, root: Path, rel: str, kind: str) -> None:
        """Record an entry the scanner cannot read as a file although its name says it would.

        Like a link, such an entry hides whatever a client would find there:
        coverage is incomplete. The first few are named; the rest are counted.
        A FIFO, socket or device in place of agent configuration
        (``.mcp.json``, ``.claude/settings.json``) is blinding, as an oversize
        copy of it is (``_agent_configuration``); a directory of that name is
        walked, so it costs one entry, and so does any other entry, a FIFO
        named ``.env`` or ``Dockerfile`` among them.
        """
        if self._walk_declared(root, rel, walk):
            # Declared, counted and named in full: it does not take the gap budget below.
            self._gap(
                rel, f"code.filesystem: {rel}: skipped, not a regular file ({kind})", reason="unscanned-input"
            )
            return
        walk.non_regular += 1
        # Only the diagnostics are bounded: past them the budget still counts
        # every entry, via quiet ledger entries, as it does for links.
        quiet = walk.non_regular > _MAX_NON_REGULAR_NOTES + 1
        blinding = kind != "directory" and self._agent_configuration(rel)
        if walk.non_regular == _MAX_NON_REGULAR_NOTES + 1:
            message = f"code.filesystem: further non-regular entries under {root} not listed"
        else:
            named = "agent configuration" if blinding else "analyzable content"
            message = f"code.filesystem: {rel}: skipped, not a regular file ({kind}) but named like {named}"
        if self.strict_coverage:
            if not quiet:
                self.ctx.error(f"{message}; coverage incomplete", reason="unscanned-input")
            else:
                self.ctx.count_incomplete("unscanned-input")
        else:
            # Otherwise one entry of known, bounded lost coverage: budgeted, not fatal.
            suffix = "coverage incomplete" if blinding else "coverage gap"
            self._ledger_gap(
                rel, f"{message}; {suffix}", blinding=blinding, quiet=quiet, reason="unscanned-input"
            )

    def _count_entry(self, walk: _WalkCounters, root: Path) -> bool:
        """Count one examined entry (a file or a link); False once ``max_files`` is reached."""
        walk.examined += 1
        # The denominator of the coverage-gap ratio: entries the walk reached,
        # not findings, so a gap is judged against the tree it occurred in.
        # Summed across roots, because walk counters restart at each one.
        self.ctx.add_coverage_examined(1)
        if walk.examined > self.max_files:
            self.ctx.error(f"code.filesystem: max_files ({self.max_files}) reached under {root}")
            self.root_listing_incomplete = True
            return False
        return True

    def _skip_link(self, root: Path, resolved_root: Path, rel: str, link: Path, walk: _WalkCounters) -> bool:
        """Record the coverage gap of a symbolic link, which the walk never follows.

        Returns False, with the reason recorded as an error, when the walk
        must stop: the link reached ``max_files`` or the connector deadline.
        """
        if not self._count_entry(walk, root):
            return False
        if walk.stop_at is not None and time.monotonic() >= walk.stop_at:
            self.ctx.error(
                f"code.filesystem: connector deadline reached while checking symbolic links under {root}; "
                "results incomplete"
            )
            self.root_listing_incomplete = True
            return False
        # A link that resolves inside the scan root loses no coverage only if
        # the target is scanned at its real path.
        target = _resolved_link_target(link, resolved_root)
        if target is not None and self._link_target_is_scanned(rel, target, resolved_root, walk):
            return True
        if PurePosixPath(rel).name.lower() in LOCKFILE_NAMES:
            # Never followed; scoped like any other lockfile that was not inventoried.
            self.lockfile_gap(rel, "symbolic link is not followed")
            return True
        message = self._unscanned_link_message(rel, link, target, resolved_root)
        alias = target is not None and self._alias_of_scanned_directory(rel, target, resolved_root)
        agent = self._agent_configuration_link(rel, link, target if alias else None)
        # Below an alias only a file link is read at its link path: a directory link could loop.
        if (
            agent
            and target is not None
            and not (walk.in_alias and target.is_dir())
            and self._readable_alias(rel, link, target, resolved_root, alias)
            and (identity := _object_identity(target)) is not None
        ):
            # Read at the link path once the walk ends (_alias_entries): no gap.
            walk.aliases.append((rel, target, identity))
            return True
        if not agent and self._walk_declared(root, rel, walk):
            # One representative note per root, like the gap below, and it
            # leaves that gap's own representative slot for an undeclared link.
            # Every declared link is counted, as the budget counts every other.
            if root not in self._declared_link_notes:
                self._declared_link_notes.add(root)
                self._gap(rel, message, reason="unresolved-link")
            else:
                self.ctx.count_declared_omissions()
            return True
        # A single representative diagnostic per root keeps hostile trees
        # from filling the report with thousands of link names. The budget
        # still counts every one of them, via the quiet ledger entries.
        walk.link_gaps += 1
        # The target's bytes exist and other tools may read them, so an
        # unscanned target is lost coverage a repository could hide behind —
        # not a file-attributable input defect.
        if self.strict_coverage:
            # One named error per root; every further link is counted under its reason.
            if root not in self._symlink_warnings:
                self._symlink_warnings.add(root)
                self.ctx.error(f"{message}; coverage incomplete", reason="unresolved-link")
            else:
                self.ctx.count_incomplete("unresolved-link")
            return True
        self._budgeted_link_gap(root, rel, link, message, agent=agent, alias=alias)
        return True

    def _reserved_budget(self, rel: str, path: Path, size: int, budget: float) -> float:
        """Return the share of ``budget`` a file must have left before the walk may start it.

        Files the reader never opens (over ``max_file_size``, which only
        records an error, or neither source, configuration nor a file-name
        signal) reserve nothing, so they cannot end the walk under a short
        deadline.
        """
        if self.model_artifact_name(path.name):
            return scan_timeout_for_size(self.scan_timeout, min(size, self.model_metadata_bytes))
        if size > self.size_limit(path.name):
            return 0.0
        will_read = _analyzed_by_name(path.name) or bool(self.index.match_file(rel))
        return budget if will_read else 0.0

    def _stop_at_deadline(self, root: Path, examined: int, remaining: int) -> None:
        """Record one error naming exactly how much of the tree the deadline left unread.

        The walk buffers its entries up front, so the remainder is exact
        arithmetic, never the budgeted re-count (and its ``at least N``
        truncation) that the lazy walk needed.
        """
        self.ctx.error(
            f"code.filesystem: connector deadline reached after {examined} of {examined + remaining} "
            f"files under {root}; results incomplete",
        )

    def walk(
        self,
        scan: _ScanState,
        scan_file: Callable[[_ScanState, str, Path, str], None],
        unread_settings: list[str],
    ) -> None:
        """Analyze every file under the scan root, each in its own failure isolation.

        Files are read relative to the root directory opened here, with no
        link followed in any component below it. The listing itself uses
        paths, so a directory replaced by a link after it was listed fails
        that file's read (incomplete coverage) instead of redirecting it.
        """
        # A single-file root is read relative to its (equally checked) parent.
        base = scan.root.parent if scan.root.is_file() else scan.root
        scan.base = base
        try:
            scan.root_fd = open_confined_directory(base)
        except (OSError, ValueError) as exc:
            # Named by its label, like the findings: a labeled root is not exposed.
            reason = _root_open_failure(exc)
            self.ctx.error(f"code.filesystem: {scan.label}: could not open the scan root safely ({reason})")
            return
        self._default_skipped = {}
        fixtures_before = self.skipped_oversize_test_fixtures
        self._file_notes = {}
        self._budgeted_defects, self._template_syntax = {}, set()
        try:
            self._walk_entries(scan, scan_file, unread_settings)
        except _WalkLimitError as exc:
            self.ctx.error(f"code.filesystem: {scan.label}: {exc}; results incomplete")
            self.root_listing_incomplete = True
        self._report_default_excluded(scan)
        skipped_fixtures = self.skipped_oversize_test_fixtures - fixtures_before
        if skipped_fixtures:
            self.ctx.warn(
                f"code.filesystem: {scan.label}: {skipped_fixtures} oversize test fixture(s) skipped unread "
                "(include_tests and scan_secrets are off); set either, or strict_coverage, to make them "
                "coverage gaps",
                incomplete=False,
            )
        self._report_file_notes(scan)

    def _walk_entries(
        self,
        scan: _ScanState,
        scan_file: Callable[[_ScanState, str, Path, str], None],
        unread_settings: list[str],
    ) -> None:
        """Start each file only while its matching budget fits before the connector deadline.

        Entries are buffered (bounded by ``max_files``) and ordered by
        ``_scan_priority`` — manifests and agent/MCP configuration first,
        source last — with smaller files before larger within each class and
        the deterministic walk order breaking ties. A deadline therefore
        degrades predictably: whatever is cut is the largest, lowest-signal
        tail, and the remainder is reported exactly. Listing itself stops at
        ``enumeration_deadline``, leaving time to scan the listed entries.
        Each entry carries its own project root, so ordering never changes
        attribution.
        """
        deadline = self.ctx.deadline
        window = deadline - time.monotonic() if deadline is not None else 0.0
        margin = scan.margin = deadline_margin(window) if deadline is not None else 0.0
        entries: list[tuple[str, Path, str, int]] = []
        try:
            self._unread_settings = []
            self._lockfile_governed = {}
            self._entry_projects = {}
            self._alias_real, self._charged_gaps = {}, {}
            self._declaring_roots = {}
            entries.extend(self._iter_entries(scan.root))
        except _WalkLimitError as exc:
            # Enumeration hit max_entries or its share of the deadline: the
            # files already enumerated are still scanned (in priority order)
            # so partial findings survive, and the limit is recorded.
            self.ctx.error(f"code.filesystem: {scan.label}: {exc}; results incomplete")
            self.root_listing_incomplete = True
        if (diff_files := scan.diff_files) is not None:
            # Filtered up front so the deadline remainder counts only files the walk would read.
            # A file read at a link path is agent configuration whichever change reached it (the
            # link, its target, or a directory link above), so it is always kept.
            entries = [
                entry
                for entry in entries
                if entry[0] in self._alias_real or self._diff_included(entry[0], diff_files)
            ]
        entries.sort(key=lambda entry: (_scan_priority(entry[0], entry[1].name), entry[3]))
        examined = 0
        # Files the walk read: only they leave re-export binding and emission work after it.
        # Never-read entries (images, oversize files) sort first and reserve nothing.
        read = 0
        for index, (rel, path, proj_root, size) in enumerate(entries):
            analysis_size = (
                min(size, self.model_metadata_bytes) if self.model_artifact_name(path.name) else size
            )
            budget = scan_timeout_for_size(self.scan_timeout, analysis_size)
            wall_cap = budget * WALL_BUDGET_FACTOR
            reserve = self._reserved_budget(rel, path, size, budget)
            if deadline is not None:
                remaining = deadline - time.monotonic()
                margin = deadline_margin(window, read)
                # The wall cap never runs into the connector deadline's margin.
                wall_cap = max(budget, min(wall_cap, remaining - margin))
                if remaining < reserve + margin:
                    if remaining > margin + self.scan_timeout:
                        # Only this file's size-scaled budget does not fit; the
                        # walk can still cover ordinary files, so record the
                        # gap for this file alone and keep going.
                        self.ctx.error(
                            f"code.filesystem: {rel}: skipped; the remaining connector deadline cannot cover "
                            f"its {reserve:.0f}s matching budget",
                        )
                        self._unread_settings.append((proj_root, rel))
                        continue
                    # Cooperative deadline: never start a file whose budget
                    # could run into the margin. Findings collected so far are
                    # returned and the engine keeps them; only a result that
                    # arrives after the deadline is discarded.
                    self._stop_at_deadline(scan.root, examined, len(entries) - index)
                    self._unread_settings.extend((root, name) for name, _, root, _ in entries[index:])
                    break
            examined += 1
            read += reserve > 0
            self._content_mcp = None
            with (
                isolated(
                    self,
                    rel,
                    "file analysis",
                    _file_failure_reason,
                    by_content=partial(self._mcp_by_content, scan, rel, path),
                ),
                self.index.scan_budget(seconds=budget, chars=size, wall_seconds=wall_cap),
            ):
                scan_file(scan, rel, path, proj_root)
        # A settings file the walk skipped can only loosen the gate of a project it read.
        for rel in unread_settings:
            if not _below_root(rel):
                # The snapshot writer refuses such a path before this point; a path that is not
                # confined to the tree must drive no listing or manifest probe outside it, and a
                # listing that names one is not trusted to be complete.
                self.ctx.warn(
                    f"code.filesystem: {scan.label}: unread settings path outside the scanned tree "
                    "ignored; coverage incomplete",
                    incomplete=True,
                )
                self.root_listing_incomplete = True
            elif scan.root.is_dir():
                self._unread_settings.append((_project_root(scan.root, rel), rel))
        for proj_root, rel in self._unread_settings:
            if (proj := scan.projects.get(proj_root)) is not None:
                _note_unread_settings(proj, rel)
        self._unread_settings = []

    def _note_declaring_root(self, directory: Path, rel_dir: str, parent: str, filenames: list[str]) -> None:
        """Record which root ``_declared_omission`` judges paths in the project root ``rel_dir`` by.

        A deployable project is judged by itself. A template's directory or one
        whose manifests do not parse is judged by ``parent``'s root, so the
        profile still declares the gaps a template's unparsed sources leave.
        Only the ``ci`` profile reads this, so no other scan probes a manifest.
        """
        if self.profile != "ci":
            return
        manifests = [
            name for name in filenames if name in PROJECT_ROOT_MARKERS and self.included(f"{rel_dir}/{name}")
        ]
        if not _marks_deployable_project(directory, rel_dir, manifests):
            self._declaring_roots[rel_dir] = self._declaring_roots.get(parent, parent)

    def _single_file_entry(self, root: Path, walk: _WalkCounters) -> Iterator[tuple[str, Path, str, int]]:
        """Yield a single-file root as ``_iter_entries`` yields a file, counted as one examined entry.

        Counted like every file a directory walk reaches, so a single-file root
        of a multi-root scan is judged against the one entry it examined, in a
        plain run as in an incremental run of that root alone (whose only part
        the connector run would otherwise floor at the objects it examined).
        """
        try:
            size = root.stat().st_size
        except OSError:
            self.ctx.error(f"code.filesystem: could not inspect {root.name}")
            return
        self._entry_projects[root.name] = "."
        if size > self.size_limit(root.name) and self._skipped_oversize(root.name, root.name, size):
            return
        if self._count_entry(walk, root):
            yield root.name, root, ".", size

    def _walk_declared(self, root: Path, rel: str, walk: _WalkCounters) -> bool:
        """``_declared_omission`` for an entry the walk is listing.

        A file's project is recorded before the walk examines it. A directory
        entry (a directory link, a directory named like a configuration file)
        has none, so the walker's lookup assigns it the project of the directory
        that lists it, and the record keeps the gap ``_gap`` then records
        consistent with this answer.
        """
        if self.profile == "ci" and rel not in self._entry_projects:
            self._entry_projects[rel] = _project_root(root, rel, walk.project_roots, budget=walk.budget)
        return self._declared_omission(rel)

    def _file_scanned_at_real_path(self, target: Path, root: Path) -> bool:
        """Whether ``target``, a resolved link target below ``root``, is a regular file the walk reads there.

        Every directory above it must be one the walk enters, and the file must
        be neither excluded nor outside the selected paths nor a name the walk
        never reads. ``_link_target_is_scanned`` and the link diagnostic share
        this test, so a message never claims coverage the walk did not give.
        """
        parts = target.relative_to(root).parts
        for depth, name in enumerate(parts[:-1], start=1):
            if self._excluded(PurePosixPath(*parts[:depth]).as_posix(), name):
                return False
        target_rel = PurePosixPath(*parts).as_posix()
        return (
            target.is_file()
            and not self._excluded_file(target_rel)
            and self.included(target_rel)
            and not _never_read_by_name(target.name)
        )

    def _directory_scanned_at_real_path(self, target: Path, root: Path) -> bool:
        """Whether ``target``, a directory below ``root``, is one the walk enters and selects.

        Every directory on its path must be one the walk enters (not excluded,
        by default or by ``exclude``) and it must lie within the selected
        paths. ``_alias_of_scanned_directory`` builds on this test.
        """
        if not target.is_dir():
            return False
        parts = target.relative_to(root).parts
        for depth, name in enumerate(parts, start=1):
            if self._excluded(PurePosixPath(*parts[:depth]).as_posix(), name):
                return False
        return self.included(PurePosixPath(*parts).as_posix() if parts else "")

    def _unscanned_link_message(self, rel: str, link: Path, target: Path | None, root: Path) -> str:
        """The diagnostic of a link the walk does not follow, stating what its target was found to be.

        ``target`` is the link's resolved target when it lies below ``root``
        (``_resolved_link_target``), else None. Only such an in-tree target is
        named, relative to the root and escaped (``_echo_name``): a path
        outside the tree is never echoed, since it would disclose the
        operator's filesystem or carry hostile text. A lookup that fails for
        any reason but absence or a loop (``EACCES``) is reported as
        unresolvable, never as outside the tree. Whether the target is walked
        at its own path uses the very tests the walk applies.
        """
        prefix = f"code.filesystem: skipped symbolic link {rel}"
        if target is None:
            kind = _link_target_kind(link)
            if kind == "missing":
                return f"{prefix} whose target does not exist or forms a link loop"
            if kind == "other" and _link_lookup_failed(link):
                return f"{prefix} whose target cannot be resolved"
            return f"{prefix} whose target is outside the scanned tree"
        shown = _echo_name(target.relative_to(root).as_posix() or ".")
        scanned = self._file_scanned_at_real_path(target, root) or self._directory_scanned_at_real_path(
            target, root
        )
        if scanned:
            return f"{prefix} to {shown}, which is walked at its own path but not assessed as the link path"
        return f"{prefix} to {shown}, which the walk does not scan (excluded or outside the selected paths)"

    def _readable_alias(self, rel: str, link: Path, target: Path, resolved_root: Path, alias: bool) -> bool:
        """Whether a link's in-tree ``target`` is read at the link path (``_alias_entries``).

        It is when the walk reads it at its own path: a directory it scans
        whole (``alias``, from ``_alias_of_scanned_directory``) or a regular
        file it reads (``_file_scanned_at_real_path``). An excluded or
        unselected target stays out of the scan at the link path too, and so
        does a directory behind a link named like a configuration file
        (``CLAUDE.md -> docs``): no client reads a directory as that file. So
        does a directory that holds the link itself (``.agents/skills ->
        ../../``): read at the link path, it would walk the tree again below it.
        """
        if target.is_dir():
            here = Path(os.path.realpath(link.parent))
            if here == target or target in here.parents:
                return False
            return alias and not self._agent_configuration(rel)
        return self._file_scanned_at_real_path(target, resolved_root)

    def _alias_of_scanned_directory(self, rel: str, target: Path, resolved_root: Path) -> bool:
        """Whether directory link ``rel`` names ``target``, a directory inside the root the walk scans whole.

        ``target`` is the link's resolved target below ``resolved_root`` (see
        ``_resolved_link_target``). Every directory on its path must be one the
        walk enters (not excluded, by default or by ``exclude``) and the
        target must lie within the selected paths, so its files are read and
        counted at their real paths. Nor may the alias read as product code
        what the walk discounts as test code there (``src/lib -> ../tests``),
        which would weaken the evidence the alias path would carry.
        """
        if not self._directory_scanned_at_real_path(target, resolved_root):
            return False
        target_rel = target.relative_to(resolved_root).as_posix()
        return not (
            _is_test_path(f"{target_rel}/{_ANY_FILE_NAME}") and not _is_test_path(f"{rel}/{_ANY_FILE_NAME}")
        )

    def _agent_configuration_link(self, rel: str, link: Path, alias_of: Path | None = None) -> bool:
        """Whether a symbolic link at ``rel`` stands for agent configuration, which no budget may absorb.

        A link named like an agent configuration file (``_agent_configuration``),
        or one to a directory, or dangling, whose path can hold such a file
        (``_agent_directory_path``): it is, or lies on the way to or within, a
        directory an agent configuration glob names (``tests/e2e/.claude``,
        ``docs/.vscode``, ``.cursor/rules/team``, ``.github/instructions``),
        not merely below a generic dot-directory (``.github/actions/setup``).
        An alias of a directory the walk scans (``alias_of``, its target) is
        then judged by what it holds: it stands for agent configuration when a
        file below it would be configuration at the alias path
        (``_alias_holds_agent_configuration``), so ``web/public/.well-known``
        aliasing a directory without an MCP manifest or agent card is an
        ordinary alias. A link to a single file is judged by its own name:
        ``.github/CODEOWNERS`` is not configuration because ``.github`` is.
        """
        if self._agent_configuration(rel, link.name):
            return True
        if _link_target_kind(link) == "file" or not self._agent_directory_path(rel):
            return False
        return alias_of is None or self._alias_holds_agent_configuration(rel, alias_of)

    def _agent_directory_path(self, rel: str) -> bool:
        """Whether a directory at ``rel`` can hold a file an agent configuration glob selects.

        Some trailing run of its components (``.claude``, ``.github/instructions``)
        lies along the directory part of a glob (``_agent_directory_globs``),
        compared case-insensitively, or reaches a wildcard there
        (``.cursor/rules/**`` holds ``.cursor/rules/team``). One generic
        dot-directory on the path does not make it so: ``.github/actions/setup``
        and ``.github/workflows`` hold no file ``.github/copilot-instructions.md``
        or ``.github/agents/*.md`` names.
        """
        parts = rel.lower().split("/")
        by_first, wildcard_first = self._agent_directory_globs()
        for start in range(len(parts)):
            window = parts[start:]
            for components in (*by_first.get(window[0], ()), *wildcard_first):
                if _on_glob_directory(window, components):
                    return True
        return False

    def _agent_directory_globs(self) -> _AgentGlobs:
        """Agent configuration globs below a dot-directory, as lower-cased components.

        Every coding-agent and MCP file-name signature glob (custom packs
        included) whose directory part names a dot-directory, without its
        leading ``**/``; the settings directories the posture reader knows
        (``.claude/**``, ``.codex/**``, ...), the agent definition directories,
        the clients' own settings files and the agent cards a site serves
        (``.well-known/agent.json``). Keyed by a literal first component, the
        rest listed apart. Computed once per connector.
        """
        if self._agent_directories is None:
            globs = {
                *(f"{name}/**" for name in (".claude", ".codex", ".gemini", ".openclaw", ".clawdbot")),
                *(f"{directory}**" for directory in _AGENT_DEFINITION_DIRS),
                *(f"{directory}/{name}" for directory, name in _CLIENT_SETTINGS_FILES),
                *(f".well-known/{name}" for name in ("agent.json", "agent-card.json", "agent_card.json")),
            }
            for signature, signal in self.index.signals_of_type("file"):
                if signature.category == "coding-agent" or signature.id == "protocol.mcp":
                    globs.update(signal.globs)
            by_first: dict[str, list[tuple[str, ...]]] = {}
            wildcard_first: list[tuple[str, ...]] = []
            for glob in sorted(globs):
                components = tuple(glob.lower().removeprefix("**/").split("/"))
                if len(components) < 2 or not any(part.startswith(".") for part in components[:-1]):
                    continue
                if _GLOB_CHARACTERS.search(components[0]):
                    wildcard_first.append(components)
                else:
                    by_first.setdefault(components[0], []).append(components)
            self._agent_directories = (by_first, wildcard_first)
        return self._agent_directories

    def _alias_holds_agent_configuration(self, rel: str, target: Path) -> bool:
        """Whether a file below ``target`` would be agent configuration at the alias path ``rel``.

        ``target`` is a directory the walk scans at its real path, where such a
        file is read without the path that makes a client read it. Its tree is
        listed, without following links, up to ``_MAX_ALIAS_ENTRIES`` entries;
        a longer one, or one that cannot be listed, is taken to hold some, and
        so is a directory link below it whose alias path could.
        """
        seen = 0
        failed: list[OSError] = []
        for directory, dirnames, filenames in os.walk(target, followlinks=False, onerror=failed.append):
            below = Path(directory).relative_to(target).as_posix()
            prefix = rel if below == "." else f"{rel}/{below}"
            links = [name for name in dirnames if os.path.islink(os.path.join(directory, name))]
            seen += len(filenames) + len(links)
            if seen > _MAX_ALIAS_ENTRIES or failed:
                return True
            if any(self._agent_configuration(f"{prefix}/{name}", name) for name in filenames):
                return True
            if any(self._agent_directory_path(f"{prefix}/{name}") for name in links):
                return True
        return bool(failed)
