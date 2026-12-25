"""Production review is read from GitHub for the candidate and included in the attested bytes."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tools.release.review import verify_review

_ROOT = Path(__file__).resolve().parents[1]
_REPO = "aisecnomad/Nexus-ShadowScan"
_SHA = "a" * 40
_URL = f"https://github.com/{_REPO}/commit/{_SHA}"
_RECORD = hashlib.sha256(b"restricted test record").hexdigest()


def _inputs() -> dict[str, Any]:
    body = {
        "schema": "shadowscan.release-review/v1",
        "commit": _SHA,
        "decision": "approve-pypi",
        "independence": "non-author-reviewer",
        "scope": ["source", "security", "tests", "packaging", "deployment"],
        "record_sha256": _RECORD,
    }
    return {
        "comment": {
            "id": 111,
            "html_url": f"{_URL}#commitcomment-111",
            "commit_id": _SHA,
            "user": {"login": "reviewer", "id": 222, "type": "User"},
            "created_at": "2026-10-01T12:34:56Z",
            "updated_at": "2026-10-01T12:34:56Z",
            "body": json.dumps(body, indent=2),
            "body_html": "raw data must stay out of the receipt",
        },
        "commit": {"sha": _SHA, "html_url": _URL, "author": {"id": 333}, "committer": {"id": 444}},
        "repository": _REPO,
        "sha": _SHA,
        "comment_id": "111",
        "reviewer_id": "222",
        "actor_id": "555",
        "triggering_actor": "maintainer",
    }


def test_public_receipt_only_contains_scoped_identifiers_and_hashes() -> None:
    inputs = _inputs()
    receipt = verify_review(**inputs)
    assert receipt == {
        "schema": "shadowscan.release-review-receipt/v1",
        "commit": _SHA,
        "comment_url": f"{_URL}#commitcomment-111",
        "reviewer_id": 222,
        "declared_scope": ["source", "security", "tests", "packaging", "deployment"],
        "record_sha256": _RECORD,
        "body_sha256": hashlib.sha256(inputs["comment"]["body"].encode()).hexdigest(),
    }


@pytest.mark.parametrize(
    "path, value",
    [
        ("sha", "b" * 40),
        ("repository", "other/fork"),
        ("comment_id", "112"),
        ("comment_id", ""),
        ("reviewer_id", ""),
        ("reviewer_id", "999"),
        ("actor_id", "222"),
        ("triggering_actor", "REVIEWER"),
        ("commit.sha", "b" * 40),
        ("commit.html_url", "https://example.org"),
        ("commit.author", None),
        ("commit.committer", None),
        ("commit.author.id", 222),
        ("commit.committer.id", 222),
        ("comment.id", 111.0),
        ("comment.user.id", True),
        ("comment.user.type", "Bot"),
        ("comment.commit_id", "b" * 40),
        ("comment.html_url", f"{_URL}#commitcomment-112"),
        ("comment.updated_at", "2026-11-01T12:34:56Z"),
        ("comment.created_at", None),
        ("comment.body", None),
        ("comment.body", "LGTM"),
        ("comment.body", "x" * 4097),
    ],
)
def test_rejects_wrong_attribution_or_candidate(path: str, value: Any) -> None:
    inputs = _inputs()
    target = inputs
    *parents, key = path.split(".")
    for name in parents:
        target = target[name]
    target[key] = value
    with pytest.raises(ValueError):
        verify_review(**inputs)


@pytest.mark.parametrize(
    "field, value",
    [
        ("commit", "b" * 40),
        ("decision", "reject"),
        ("independence", "author"),
        ("record_sha256", "unavailable"),
        ("record_sha256", "0" * 64),
        ("record_sha256", hashlib.sha256(b"").hexdigest()),
        ("record_sha256", None),
        ("scope", []),
        ("scope", ["source", "tests"]),
        ("extra", "unexpected private field"),
    ],
)
def test_rejects_incomplete_or_ambiguous_review(field: str, value: Any) -> None:
    inputs = _inputs()
    comment = inputs["comment"]
    body = json.loads(comment["body"])
    if value is None:
        del body[field]
    else:
        body[field] = value
    comment["body"] = json.dumps(body)
    with pytest.raises(ValueError):
        verify_review(**inputs)


def test_duplicate_decision_rejected() -> None:
    inputs = _inputs()
    comment = inputs["comment"]
    comment["body"] = '{"decision":"reject",' + comment["body"][1:]
    with pytest.raises(ValueError, match="unambiguous"):
        verify_review(**inputs)


@pytest.mark.parametrize(
    "overrides, allowed",
    [
        pytest.param({}, True, id="maintainer-dispatch"),
        pytest.param({"GITHUB_TRIGGERING_ACTOR": "MAINTAINER"}, True, id="same-login-different-case"),
        pytest.param({"MAINTAINER_ID": ""}, False, id="unconfigured"),
        pytest.param({"MAINTAINER_ID": "0555", "GITHUB_ACTOR_ID": "0555"}, False, id="leading-zero"),
        pytest.param({"MAINTAINER_ID": "0", "GITHUB_ACTOR_ID": "0"}, False, id="zero"),
        pytest.param({"MAINTAINER_ID": "5*"}, False, id="literal-not-glob"),
        pytest.param({"REVIEWER_ID": ""}, False, id="no-reviewer"),
        pytest.param({"REVIEWER_ID": "222\n"}, False, id="invalid-reviewer-id"),
        pytest.param({"REVIEWER_ID": "555"}, False, id="maintainer-cannot-review"),
        pytest.param({"GITHUB_ACTOR_ID": "777"}, False, id="other-original-actor"),
        pytest.param({"GITHUB_TRIGGERING_ACTOR": "other"}, False, id="other-rerun-actor"),
        pytest.param({"GITHUB_TRIGGERING_ACTOR": "maint*"}, False, id="trigger-not-glob"),
        pytest.param({"GITHUB_TRIGGERING_ACTOR": ""}, False, id="missing-trigger"),
        pytest.param({"GITHUB_ACTOR": "", "GITHUB_TRIGGERING_ACTOR": ""}, False, id="no-logins"),
    ],
)
def test_production_dispatch_and_rerun_identity(
    tmp_path: Path, overrides: dict[str, str], allowed: bool
) -> None:
    """Run the actual first step with only synthetic account identities, outside the checkout."""
    workflow = yaml.safe_load((_ROOT / ".github/workflows/release.yml").read_text())
    guard = workflow["jobs"]["build"]["steps"][0]
    assert guard["if"] == "inputs.publish == 'pypi'"
    env = {
        "MAINTAINER_ID": "555",
        "REVIEWER_ID": "222",
        "GITHUB_ACTOR_ID": "555",
        "GITHUB_ACTOR": "maintainer",
        "GITHUB_TRIGGERING_ACTOR": "maintainer",
    }
    result = subprocess.run(
        ["bash", "-e", "-c", guard["run"]],
        env=env | overrides,
        cwd=tmp_path,
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == (0 if allowed else 1)
    assert not result.stdout
    assert (b"designated maintainer" in result.stderr) is not allowed


def _scripts() -> tuple[str, str]:
    workflow = yaml.safe_load((_ROOT / ".github/workflows/release.yml").read_text())
    dispatch = workflow.get("on", workflow.get(True))["workflow_dispatch"]["inputs"]
    assert dispatch["review_comment_id"]["required"] is False
    assert dispatch["review_comment_id"]["type"] == "string"
    jobs = workflow["jobs"]
    steps = jobs["build"]["steps"]
    verify = next(step for step in steps if "python -m tools.release.review" in step.get("run", ""))
    manifest = next(step for step in steps if "tools.release.evidence manifest" in step.get("run", ""))
    assert steps.index(verify) < steps.index(manifest)
    gates = jobs["publication-gate"]["steps"]
    assert any(
        '[[ "$PUBLISH" == "testpypi" || "$PUBLISH" == "pypi" ]] || exit 1' in step.get("run", "")
        for step in gates
    )
    gate = next(step for step in gates if "release-review.json" in step.get("run", ""))
    assert gate["working-directory"] == "publication-input"
    assert any("sha256sum --check SHA256SUMS" in step.get("run", "") for step in gates[: gates.index(gate)])
    for step in (verify, gate):
        assert step["if"] == "inputs.publish == 'pypi'"
        assert step["env"] == {
            "GH_TOKEN": "${{ github.token }}",
            "REVIEW_COMMENT_ID": "${{ inputs.review_comment_id }}",
            "REVIEWER_ID": "${{ vars.RELEASE_REVIEWER_ID }}",
        }
        assert not step.get("continue-on-error")
    return verify["run"], gate["run"]


def test_workflow_verification_and_preapproval_recheck_use_read_only_github_responses(tmp_path: Path) -> None:
    verify, recheck = _scripts()
    inputs = _inputs()
    candidate = tmp_path / "publication-input"
    candidate.mkdir()
    for name in ("commit", "comment"):
        (tmp_path / name).write_text(json.dumps(inputs[name]))
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/bin/bash\n"
        'case "$*" in\n'
        '  "api repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA?per_page=1") cat "$RUNNER_TEMP/commit";;\n'
        '  "api repos/$GITHUB_REPOSITORY/comments/111") cat "$RUNNER_TEMP/comment";;\n'
        "  *) exit 64;;\n"
        "esac\n"
    )
    gh.chmod(0o700)
    env = {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "RUNNER_TEMP": str(tmp_path),
        "CANDIDATE_DIR": str(candidate),
        "GITHUB_ACTOR_ID": "555",
        "GITHUB_TRIGGERING_ACTOR": "maintainer",
        "GITHUB_REPOSITORY": _REPO,
        "GITHUB_SHA": _SHA,
        "REVIEWER_ID": "222",
        "REVIEW_COMMENT_ID": "111",
    }

    def run(script: str, cwd: Path, **overrides: str) -> int:
        return subprocess.run(
            ["bash", "-c", script], cwd=cwd, env=env | overrides, timeout=15, capture_output=True
        ).returncode

    assert run(verify, _ROOT, REVIEW_COMMENT_ID="") != 0
    assert run(verify, _ROOT, REVIEWER_ID="") != 0
    assert run(verify, _ROOT) == 0
    receipt = candidate / "release-review.json"
    assert json.loads(receipt.read_text()) == verify_review(**inputs)
    assert run(verify, _ROOT) != 0  # Never overwrite an existing receipt.
    checksums = candidate / "SHA256SUMS"
    checksums.write_text("")
    assert run(recheck, candidate) != 0
    checksums.write_text(f"{hashlib.sha256(receipt.read_bytes()).hexdigest()}  release-review.json\n")
    assert run(recheck, candidate) == 0
    assert run(recheck, candidate, REVIEWER_ID="999") != 0
    assert run(recheck, candidate, GITHUB_TRIGGERING_ACTOR="Reviewer") != 0
    comment = tmp_path / "comment"
    changed = inputs["comment"]
    changed["body"] += " "
    comment.write_text(json.dumps(changed))
    assert run(recheck, candidate) != 0
    comment.unlink()
    assert run(recheck, candidate) != 0
