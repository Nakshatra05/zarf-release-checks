"""Replay the Scorecard v5.7.0 transfer test with a local, disposable Zarf key.

Python 3.9+, Zarf v1.1.1 and the verifier pinned by Scorecard v5.7.0.
Run interactively. No cluster, registry, upload or extracted executable is used.
The upstream verifier may need network access. This is a connected test.
"""

import argparse
import hashlib
import io
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from check_metadata import CHECKS, EXPECTED, HERE, OTHER, PROOF, check_target

REPOSITORY = "github.com/ossf/scorecard"
TAG = "v5.7.0"
BUILDER = "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.1.0"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ensure(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def member(tar, path):
    hits = [m for m in tar if m.name == path]
    ensure(len(hits) == 1 and hits[0].isfile(), f"Expected one regular file {path}")
    ensure(hits[0].size < 64 * 1024 * 1024, "Unexpected member size")
    with tar.extractfile(hits[0]) as f:
        return f.read()


def recover(package, name):
    # Only access known members of the locally created package, never extractall.
    with tarfile.open(package, mode="r:") as tar:
        component = member(tar, "components/scorecard.tar")
    with tarfile.open(fileobj=io.BytesIO(component), mode="r:") as tar:
        return {
            n: member(tar, f"scorecard/files/{i}/{n}")
            for i, n in enumerate([name, CHECKS, PROOF])
        }


def run_test(args, root):
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper()
        in (
            "PATH",
            "SYSTEMROOT",
            "TEMP",
            "TMP",
            "COMSPEC",
            "PATHEXT",
            "WINDIR",
            "LANG",
            "LC_ALL",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "NO_PROXY",
        )
    }
    env.update(
        HOME=str(root),
        USERPROFILE=str(root),
        LOCALAPPDATA=str(root),
        APPDATA=str(root),
        ZARF_CACHE=str(root / "cache"),
        NO_COLOR="1",
    )

    def run(cli, *argv, cwd=root, expected=0, contains=""):
        try:
            p = subprocess.run(
                [cli, *argv],
                cwd=cwd,
                env=env,
                capture_output=True,
                check=False,
                text=True,
                encoding="utf8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError("Command timed out") from None
        out = re.sub(r"\x1b\[[\d;]*m", "", p.stdout + p.stderr)
        ensure(
            p.returncode == expected and contains.lower() in out.lower(),
            f"Unexpected result from {cli.name} {argv[0]}\n" + out[-950:],
        )
        return out

    run(args.zarf, "version", contains="v1.1.1")
    run(args.verifier, "version", contains="ea584f4502babc6f60d9bc799dbbb13c1caa9ee6")
    template = (HERE / "scorecard.zarf.yaml").read_text(encoding="utf-8-sig")
    for name in (EXPECTED, OTHER):
        ensure(
            (args.assets / name).is_file(), f"Download the release asset {name} first"
        )
    password = secrets.token_hex(8)
    print(
        "Test ONLY. At both prompts enter this temporary value:", password, flush=True
    )
    subprocess.run(
        [args.zarf, "tools", "gen-key"], cwd=root, env=env, check=True, timeout=180
    )
    print("Zarf v1.1.1 | Scorecard v5.7.0 | slsa-verifier v2.7.1")
    print("Connected run. Local package key. Target Linux AMD64.")
    for index, name in enumerate([EXPECTED, OTHER]):
        case = root / f"case-{index}"
        case.mkdir()
        (case / "zarf.yaml").write_text(
            template.replace(EXPECTED, name), encoding="utf8"
        )
        shutil.copyfile(args.assets / name, case / name)
        for meta in (CHECKS, PROOF):
            shutil.copyfile(HERE / meta, case / meta)
        run(
            args.zarf,
            "package",
            "create",
            ".",
            "--architecture",
            "amd64",
            "--skip-sbom",
            "--confirm",
            "--signing-key",
            str(root / "cosign.key"),
            "--signing-key-pass",
            password,
            cwd=case,
        )
        (archive,) = case.glob("zarf-package-*.tar")
        run(
            args.zarf,
            "package",
            "verify",
            archive.name,
            "--key",
            str(root / "cosign.pub"),
            cwd=case,
            contains="verification complete",
        )
        received = recover(archive, name)
        ensure(
            all(data == (case / n).read_bytes() for n, data in received.items()),
            "One or more files changed in transit",
        )
        dest = case / "received"
        dest.mkdir()
        for n, data in received.items():
            (dest / n).write_bytes(data)
        digest = sha(received[name])

        def slsa(tag, expected=0, contains="PASSED", *, name=name, dest=dest):
            return run(
                args.verifier,
                "verify-artifact",
                "--provenance-path",
                PROOF,
                "--source-uri",
                REPOSITORY,
                "--source-tag",
                tag,
                name,
                cwd=dest,
                expected=expected,
                contains=contains,
            )

        attestation = slsa(TAG)
        ensure(BUILDER in attestation, "Unexpected SLSA builder")
        allowed = check_target(name, digest, received[CHECKS], received[PROOF])
        ensure(allowed == (index == 0), "Unexpected target decision")
        print(f"\n{name} | {len(received[name])} bytes")
        print(f"SHA-256 {digest}")
        print("Zarf key verified | 3 files identical | upstream SLSA verified")
        print("Builder", BUILDER)
        print("Linux AMD64 selection:", "ACCEPT" if allowed else "REJECT")
        if index == 1:
            ensure(
                not check_target(EXPECTED, digest, received[CHECKS], received[PROOF]),
                "ARM64 payload accepted under the expected AMD64 name",
            )
            print("ARM64 bytes with the expected AMD64 name: REJECT")
        if index == 0:
            bad = slsa("v5.7.1", expected=1, contains="v5.7.1")
            ensure("tag" in bad.lower(), "Wrong tag was not diagnosed")
            print("Control for unexpected source tag v5.7.1: REJECT")
    print(
        "\nTwo signed transfers passed their checks. Only the AMD64 payload matched the target."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("zarf", "verifier", "assets"):
        parser.add_argument(
            "--" + flag, required=True, type=lambda p: Path(p).resolve()
        )
    with tempfile.TemporaryDirectory(prefix="scorecard-roundtrip-") as work:
        run_test(parser.parse_args(), Path(work))
