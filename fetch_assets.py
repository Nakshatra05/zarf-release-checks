"""Retrieve public test inputs. This script never executes a downloaded asset."""

import argparse
import shutil
import tempfile
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

from check_metadata import CHECKS, EXPECTED, HERE, OTHER, PROOF, compare

ZARF = "https://github.com/zarf-dev/zarf/releases/download/v1.1.1/"
SCORECARD = "https://github.com/ossf/scorecard/releases/download/v5.7.0/"
MANIFEST_DIGEST = "19fe40f01799e0ef299a380fbf0fb01b6a43578ccd1eb892bdcf2728ff70c6d4"
CACHE = HERE / "assets"


def download(url, name, digest, keep=True):
    if Path(name).name != name or not name:
        raise ValueError("Unexpected filename")
    CACHE.mkdir(exist_ok=True)
    path = CACHE / name
    h = sha256()
    size = 0
    with tempfile.TemporaryFile(dir=CACHE) as tmp:
        existing = path.is_file()
        with path.open("rb") if existing else urlopen(url + name, timeout=120) as src:
            if not existing and not src.geturl().startswith("https://"):
                raise ValueError("Expected HTTPS")
            while block := src.read(1024 * 512):
                h.update(block)
                size += len(block)
                if keep and not existing:
                    tmp.write(block)
        if h.hexdigest() != digest:
            raise ValueError(f"SHA-256 mismatch for {name}")
        if keep and not existing:
            tmp.seek(0)
            with path.open("xb") as dest:
                shutil.copyfileobj(tmp, dest)
    print(name, size, h.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", choices=["sboms", "binaries", "scorecard"])
    mode = parser.parse_args().dataset
    if mode == "scorecard":
        records = compare((HERE / CHECKS).read_bytes(), (HERE / PROOF).read_bytes())
        for name in (EXPECTED, OTHER):
            download(SCORECARD, name, records[name])
        return
    download(ZARF, "checksums.txt", MANIFEST_DIGEST)
    lines = (CACHE / "checksums.txt").read_text().splitlines()
    manifest = {name: digest for digest, name in (line.split() for line in lines)}
    for arch in ("amd64", "arm64"):
        if mode == "sboms":
            name = f"sbom_zarf_v1.1.1_Windows_{arch}.sbom"
            download(ZARF, name, manifest[name])
        else:
            name = f"zarf_v1.1.1_Windows_{arch}.exe"
            download(ZARF, name, manifest[name], keep=False)


if __name__ == "__main__":
    main()
