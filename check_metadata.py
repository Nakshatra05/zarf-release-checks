"""Compare the six Scorecard v5.7.0 archive records. Signatures are checked separately."""

import argparse
import base64
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKS = "scorecard_checksums.txt"
PROOF = "multiple.intoto.jsonl"
EXPECTED = "scorecard_5.7.0_linux_amd64.tar.gz"
OTHER = "scorecard_5.7.0_linux_arm64.tar.gz"


def index(rows):
    by_name = {}
    for name, digest in rows:
        if not name or name in by_name or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("Missing name, duplicate name or invalid SHA-256")
        by_name[name] = digest
    return by_name


def compare(checks, proof):
    lines = (line.split() for line in checks.decode().splitlines())
    expected = index((name, digest) for digest, name in lines)
    envelope = json.loads(proof)["dsseEnvelope"]
    payload = base64.b64decode(envelope["payload"], validate=True)
    items = json.loads(payload)["subject"]
    actual = index((s["name"], s["digest"]["sha256"]) for s in items)
    if len(expected) != 6 or actual != expected:
        raise ValueError("Release metadata mismatch")
    return actual


def check_target(name, digest, checks, proof):
    """The requested target is independent of package metadata."""
    subjects = compare(checks, proof)
    return name == EXPECTED and digest == subjects[EXPECTED]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, default=HERE, nargs="?")
    folder = parser.parse_args().folder
    try:
        subjects = compare(
            (folder / CHECKS).read_bytes(), (folder / PROOF).read_bytes()
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SystemExit(f"Metadata check failed: {exc}") from None
    print(f"Matched {len(subjects)} archive names and digests. Signatures unchecked.")
