"""Offline pairing exercise for two Zarf v1.1.1 Windows SBOMs. Python 3.9+."""

import json
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "assets"
ARCHES = ("amd64", "arm64")


def digest_map():
    entries = {}
    for row in (ROOT / "checksums.txt").read_text(encoding="utf-8").splitlines():
        digest, name = row.split(maxsplit=1)
        if name in entries or len(digest) != 64 or len(bytes.fromhex(digest)) != 32:
            raise ValueError(f"Invalid or duplicate entry for {name}")
        entries[name] = digest.lower()
    return entries


def subject(data, expected):
    if sha256(data).hexdigest() != expected:
        raise ValueError("SBOM bytes differ from the manifest")
    doc = json.loads(data)
    files = [f for f in doc["files"] if f["fileName"] == "zarf.exe"]
    if len(files) != 1:
        raise ValueError("Expected exactly one zarf.exe file record")
    values = [
        c["checksumValue"] for c in files[0]["checksums"] if c["algorithm"] == "SHA256"
    ]
    if len(values) != 1:
        raise ValueError("Expected exactly one SHA256 in the file record")
    return values[0], len(doc["packages"])


def run():
    manifest = digest_map()
    subjects, binaries = {}, {}
    for arch in ARCHES:
        name = f"sbom_zarf_v1.1.1_Windows_{arch}.sbom"
        raw = (ROOT / name).read_bytes()
        subjects[arch], n = subject(raw, manifest[name])
        binaries[arch] = manifest[f"zarf_v1.1.1_Windows_{arch}.exe"]
        print(
            f"{arch} SBOM matches manifest | {n} packages | zarf.exe {subjects[arch]}"
        )
    for target in ARCHES:
        for source in ARCHES:
            match = subjects[source] == binaries[target]
            print(
                f"{target} target + {source} SBOM -> {'MATCH' if match else 'REJECT'}"
            )
            if match != (source == target):
                raise RuntimeError("Unexpected result for this release")
    try:
        subject(raw + b" ", manifest[name])
    except ValueError as error:
        print(f"Modified SBOM -> REJECT ({error})")
    else:
        raise RuntimeError("Modified SBOM unexpectedly passed")
    print("Expected results reproduced. The manifest itself was not authenticated.")


if __name__ == "__main__":
    run()
