"""Check a local NexusShadowScan distribution against approved pins and GitHub provenance."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

from shadowscan.utils.files import changed_since, open_confined_file
from tools.release.assets import RELEASE_SDIST, RELEASE_WHEEL, attestation_identity

REPOSITORY = "aisecnomad/Nexus-ShadowScan"


def _matches(stream: BinaryIO, original: os.stat_result, expected: str) -> bool:
    """Hash at most the initial file size and check identity on both sides of the read."""
    remaining = original.st_size
    if not remaining or changed_since(original, stream.fileno()):
        return False
    digest = hashlib.sha256()
    while remaining:
        chunk = stream.read(min(remaining, 1024 * 1024))
        if not chunk:
            return False
        digest.update(chunk)
        remaining -= len(chunk)
    return not changed_since(original, stream.fileno()) and digest.hexdigest() == expected


def _verify_attestation(path: Path, identity: list[str]) -> None:
    # Use only the CLI's exit status. Its diagnostics can contain untrusted
    # server text, and operator credentials must never enter the receipt.
    try:
        result = subprocess.run(
            ["gh", "attestation", "verify", str(path), *identity],
            env={**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=180,
            check=False,
        )
    except FileNotFoundError:
        raise ValueError("GitHub CLI (gh) is required") from None
    except (OSError, subprocess.SubprocessError):
        raise ValueError("GitHub attestation verification could not complete") from None
    if result.returncode != 0:
        raise ValueError("GitHub attestation verification failed")


def verify_artifact(path: Path, *, commit: str, sha256: str) -> dict[str, str]:
    """Check one privately staged file without extracting or importing its contents."""
    identity = attestation_identity(REPOSITORY, commit)
    if not re.fullmatch(r"[0-9a-f]{64}", sha256) or sha256 == "0" * 64:
        raise ValueError("expected an approved SHA-256 digest in lowercase hexadecimal")
    if not (RELEASE_WHEEL.fullmatch(path.name) or RELEASE_SDIST.fullmatch(path.name)):
        raise ValueError("expected a NexusShadowScan release wheel or source distribution")
    path = path.absolute()
    with open_confined_file(path, label="artifact") as (stream, before):
        if not _matches(stream, before, sha256):
            raise ValueError("artifact is empty, changed or does not match the approved SHA-256")
        _verify_attestation(path, identity)
        # gh opens by name. Reopen without following links and compare the
        # inode, timestamps and contents while the original descriptor is held.
        with open_confined_file(path, label="artifact") as (current, _):
            if not _matches(current, before, sha256):
                raise ValueError("artifact changed during verification")
    return {"repository": REPOSITORY, "commit": commit, "artifact": path.name, "sha256": sha256}


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("artifact", type=Path, help="privately staged wheel or sdist")
    parser.add_argument("--commit", required=True, action="append", help="reviewed 40-character commit")
    parser.add_argument("--sha256", required=True, action="append", help="independently approved file digest")
    args = parser.parse_args(argv)
    if len(args.commit) != 1 or len(args.sha256) != 1:
        parser.error("provide exactly one reviewed commit and one approved SHA-256")
    try:
        receipt = verify_artifact(args.artifact, commit=args.commit[0], sha256=args.sha256[0])
    except OSError:
        parser.error("cannot safely read the staged artifact")
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
