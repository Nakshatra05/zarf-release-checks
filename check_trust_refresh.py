"""Repeat the limited proxy check with Scorecard v5.7.0. This does not isolate the machine."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
if len(sys.argv) != 3:
    sys.exit(
        "Pass a trusted slsa-verifier v2.7.1 path and the Scorecard assets folder."
    )
verifier = Path(sys.argv[1]).resolve()
archive = Path(sys.argv[2]).resolve() / "scorecard_5.7.0_linux_amd64.tar.gz"
with tempfile.TemporaryDirectory() as tmp:
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper()
        in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC", "PATHEXT", "WINDIR")
    }
    env.update(
        USERPROFILE=tmp,
        HOME=tmp,
        APPDATA=tmp,
        LOCALAPPDATA=tmp,
        HTTPS_PROXY="http://127.0.0.1:0",
        HTTP_PROXY="http://127.0.0.1:0",
        NO_PROXY="",
    )
    p = subprocess.run(
        [
            verifier,
            "verify-artifact",
            "--provenance-path",
            here / "multiple.intoto.jsonl",
            "--source-uri",
            "github.com/ossf/scorecard",
            "--source-tag",
            "v5.7.0",
            archive,
        ],
        cwd=tmp,
        env=env,
        capture_output=True,
        check=False,
        text=True,
        timeout=90,
    )
    out = p.stdout + p.stderr
    print("Exit", p.returncode)
    print(out)
    if p.returncode != 1 or "tuf refresh failed" not in out.lower():
        sys.exit("The specific trust metadata failure was not reproduced here.")
    print("Observed the trust metadata refresh dependency. This is a proxy test only.")
