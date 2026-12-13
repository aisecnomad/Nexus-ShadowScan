"""Verify a GitHub release-review declaration for the dispatched main commit.

The workflow fetches both records directly with read-only access. The receipt
binds an account and declaration to a candidate. Neither account ownership,
the private review record nor the work described in that record is audited here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from shadowscan.utils.files import read_policy_text
from shadowscan.utils.safe_json import strict_json_loads

_SCOPE = ["source", "security", "tests", "packaging", "deployment"]
_ID = re.compile(r"[1-9][0-9]{0,18}")


def _object(text: str) -> dict[str, Any]:
    try:
        data = strict_json_loads(text)
    except (ValueError, RecursionError):
        raise ValueError("review evidence must be unambiguous JSON") from None
    if not isinstance(data, dict):
        raise ValueError("review evidence must be an object")
    return data


def _account_id(account: Any) -> int:
    if not isinstance(account, dict) or type(account.get("id")) is not int or account["id"] <= 0:
        raise ValueError("GitHub account attribution missing or invalid")
    return int(account["id"])


def _reviewer(
    account: Any, commit: dict[str, Any], reviewer_id: str, actor_id: str, triggering_actor: str
) -> int:
    reviewer = _account_id(account)
    if str(reviewer) != reviewer_id or account.get("type") != "User":
        raise ValueError("release declaration must be from the configured reviewer account")
    login = account.get("login")
    if not isinstance(login, str) or not login or not triggering_actor:
        raise ValueError("missing reviewer or workflow actor")
    if login.casefold() == triggering_actor.casefold() or reviewer in {
        int(actor_id),
        _account_id(commit.get("author")),
        _account_id(commit.get("committer")),
    }:
        raise ValueError("reviewer cannot be the workflow actor, candidate author or committer")
    return reviewer


def _declaration(body: Any, sha: str) -> dict[str, str]:
    if not isinstance(body, str) or len(body) > 4096:
        raise ValueError("missing or oversized review declaration")
    data = _object(body)
    digest = data.pop("record_sha256", None)
    if (
        not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or digest in {"0" * 64, hashlib.sha256(b"").hexdigest()}
    ):
        raise ValueError("expected a SHA-256 digest of the retained nonempty review record")
    if data != {
        "schema": "shadowscan.release-review/v1",
        "commit": sha,
        "decision": "approve-pypi",
        "independence": "non-author-reviewer",
        "scope": _SCOPE,
    }:
        raise ValueError("expected explicit approval, independence and complete scope for this commit")
    return {"record_sha256": digest, "body_sha256": hashlib.sha256(body.encode()).hexdigest()}


def verify_review(
    comment: dict[str, Any],
    commit: dict[str, Any],
    *,
    repository: str,
    sha: str,
    comment_id: str,
    reviewer_id: str,
    actor_id: str,
    triggering_actor: str,
) -> dict[str, Any]:
    """Project only verified identifiers, fixed scope labels and digests into the public receipt."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", repository):
        raise ValueError("invalid repository")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("expected the full candidate SHA")
    if not all(_ID.fullmatch(value) for value in (comment_id, reviewer_id, actor_id)):
        raise ValueError(
            "review comment, configured reviewer and workflow actor IDs must be positive integers"
        )
    commit_url = f"https://github.com/{repository}/commit/{sha}"
    comment_url = f"{commit_url}#commitcomment-{comment_id}"
    if commit.get("sha") != sha or commit.get("html_url") != commit_url:
        raise ValueError("GitHub commit does not match this repository and candidate")
    if (
        type(comment.get("id")) is not int
        or comment["id"] != int(comment_id)
        or comment.get("html_url") != comment_url
        or comment.get("commit_id") != sha
    ):
        raise ValueError("GitHub review comment does not match this repository, candidate and comment ID")
    created = comment.get("created_at")
    if not isinstance(created, str) or created != comment.get("updated_at"):
        raise ValueError("expected an unedited release review comment")
    try:
        datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("invalid GitHub comment timestamp") from None
    reviewer = _reviewer(comment.get("user"), commit, reviewer_id, actor_id, triggering_actor)
    return {
        "schema": "shadowscan.release-review-receipt/v1",
        "commit": sha,
        "comment_url": comment_url,
        "reviewer_id": reviewer,
        "declared_scope": _SCOPE.copy(),
        **_declaration(comment.get("body"), sha),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comment", type=Path, required=True)
    parser.add_argument("--commit", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    for name in ("repository", "sha", "comment-id", "reviewer-id", "actor-id", "triggering-actor"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    try:
        receipt = verify_review(
            _object(read_policy_text(args.comment, max_bytes=512 * 1024)),
            _object(read_policy_text(args.commit, max_bytes=8 * 1024 * 1024)),
            repository=args.repository,
            sha=args.sha,
            comment_id=args.comment_id,
            reviewer_id=args.reviewer_id,
            actor_id=args.actor_id,
            triggering_actor=args.triggering_actor,
        )
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(receipt, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
