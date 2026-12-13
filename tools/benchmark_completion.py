"""Check collection independently of fact scores on the pinned ShadowBench code corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from shadowscan.utils.files import read_policy_bytes
from shadowscan.utils.safe_json import strict_json_loads
from tools.benchmark_suite import EVIDENCE, ROOT, SOURCE_PATHS

# Verified 9 December 2026 run 48408445883, artifact 16339545297.
# A newly incomplete repository fails even if another one recovered.
# Exclude the two recoveries reproduced on pinned inputs (gpt-researcher
# and semantic-kernel). Further reductions require the same evidence.
PREVIOUSLY_INCOMPLETE = frozenset(
    {
        "Aider-AI__aider",
        "GoogleCloudPlatform__agent-starter-pack",
        "OpenInterpreter__open-interpreter",
        "awslabs__amazon-bedrock-agent-samples",
        "cline__cline",
        "deepset-ai__haystack-cookbook",
        "github__awesome-copilot",
        "google-gemini__gemini-cli",
        "google__adk-samples",
        "jenkinsci__docker-agent",
        "langchain-ai__open_deep_research",
        "mastra-ai__mastra",
        "openai__codex",
        "pydantic__pydantic-ai",
    }
)
TARGET_PERCENT = 99


def _population() -> set[str]:
    corpus = read_policy_bytes(ROOT / "benchmark-suite" / SOURCE_PATHS["code_corpus"], max_bytes=4 << 20)
    digest = strict_json_loads(EVIDENCE.read_bytes())["sources"]["code_corpus"]["sha256"]
    if hashlib.sha256(corpus).hexdigest() != digest:
        raise ValueError("unexpected corpus")
    entries = strict_json_loads(corpus)["repos"]
    population = {repo["id"] for repo in entries}
    if (
        len(population) != 87
        or len(entries) != len(population)
        or not population.issuperset(PREVIOUSLY_INCOMPLETE)
    ):
        raise ValueError("unexpected repository set")
    return population


def _incomplete(row: dict[str, Any]) -> bool:
    if row["tool"] != "shadowscan" or row["status"] != "ok" or row.get("error") is not None:
        raise ValueError("unavailable result")
    commands = row["commands"]
    if not isinstance(commands, list) or len(commands) != 1:
        raise ValueError("expected one scan")
    command = commands[0]
    code = command["exit_code"]
    if command["timed_out"] is not False or command["ok"] is not True:
        raise ValueError("unsuccessful command")
    if type(code) is not int or code not in (0, 3) or row["detail"]["incomplete"] is not (code == 3):
        raise ValueError("inconsistent coverage")
    return code == 3


def evaluate(runs: dict[str, Any], population: set[str], repos: str = "") -> dict[str, Any]:
    """Account for every selected repository, including controls and near misses."""
    requested = [item.strip() for item in repos.split(",")] if repos else list(population)
    selected = set(requested)
    if not selected or not selected <= population or len(selected) != len(requested):
        raise ValueError("invalid selection")
    rows = runs["results"]
    if not isinstance(rows, list) or len(rows) != len(selected) or {row["repo"] for row in rows} != selected:
        raise ValueError("unexpected or missing results")
    incomplete = {row["repo"] for row in rows if _incomplete(row)}
    complete = len(selected) - len(incomplete)
    full = selected == population
    return {
        "selected": len(selected),
        "complete": complete,
        "full_corpus": full,
        "incomplete": sorted(incomplete),
        "newly_incomplete": sorted(incomplete - PREVIOUSLY_INCOMPLETE),
        "target_percent": TARGET_PERCENT,
        "target_met": complete * 100 >= TARGET_PERCENT * len(selected) if full else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path)
    parser.add_argument("--repos", default="")
    parser.add_argument("--require-target", action="store_true")
    args = parser.parse_args(argv)
    try:
        runs = strict_json_loads(read_policy_bytes(args.runs, max_bytes=32 << 20))
        result = evaluate(runs, _population(), args.repos)
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        print(json.dumps({"error": "invalid_collection_evidence_or_corpus"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return int(bool(result["newly_incomplete"]) or (args.require_target and result["target_met"] is not True))


if __name__ == "__main__":
    raise SystemExit(main())
