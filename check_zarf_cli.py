"""Zarf v1.1.1 consumer check. Run with Python 3.9+ and the official Zarf CLI.
Use a private temporary directory, never install or deploy a package.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

cli = (
    str(Path(sys.argv[1]).resolve())
    if len(sys.argv) > 1 and sys.argv[1] != "--signed"
    else shutil.which("zarf")
)
if not cli:
    sys.exit("Pass the path of your verified Zarf v1.1.1 executable.")
config = """kind: ZarfPackageConfig
metadata:
  name: verification-demo
  version: 0.1.0
components:
  - name: message
    required: true
    files:
      - source: message.txt
        target: ./message.txt
"""
with tempfile.TemporaryDirectory(prefix="zarf-check-") as tmp:
    root = Path(tmp)
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper()
        in (
            "PATH",
            "SYSTEMROOT",
            "WINDIR",
            "TEMP",
            "TMP",
            "COMSPEC",
            "PATHEXT",
            "LANG",
            "LC_ALL",
        )
    }
    env.update(
        HOME=tmp,
        USERPROFILE=tmp,
        ZARF_CACHE=str(root / "cache"),
        ZARF_NO_COLOR="true",
        NO_COLOR="1",
    )

    def run(*args, stdin="", expected=0, needle=None):
        p = subprocess.run(
            [cli, *args],
            cwd=tmp,
            env=env,
            capture_output=True,
            check=False,
            text=True,
            encoding="utf8",
            errors="replace",
            input=stdin,
            timeout=60,
        )
        out = re.sub(r"\x1b\[[\d;]*m", "", p.stdout + p.stderr).replace(str(root), ".")
        print(
            "zarf",
            *(args[:-1] + ("[test only]",) if "--signing-key-pass" in args else args),
            "-> exit",
            p.returncode,
        )
        if p.returncode != expected or (needle and needle.lower() not in out.lower()):
            raise RuntimeError(out[-1000:])
        if needle:
            print("  observed", needle)
        return out

    run("version", needle="v1.1.1")
    run(
        "package",
        "verify",
        "--help",
        needle="Verify an unsigned package (checksums only)",
    )
    (root / "zarf.yaml").write_text(config, encoding="utf8")
    (root / "message.txt").write_text("Hello from the release test.\n", encoding="utf8")
    run("package", "create", ".", "--confirm", "--skip-sbom")
    (pkg,) = root.glob("zarf-package-*.tar.zst")
    run("package", "verify", pkg.name, expected=1, needle="package is not signed")
    print("The unsigned case behaved as expected.")
    if "--signed" in sys.argv:
        # For a disposable local control, use an interactive terminal.
        import secrets

        pw = secrets.token_hex(10)

        def new_pair():
            print(
                "Temporary example only. Enter this disposable value twice:",
                pw,
                flush=True,
            )
            subprocess.run(
                [cli, "tools", "gen-key"], cwd=tmp, env=env, check=True, timeout=240
            )

        new_pair()
        (root / "cosign.pub").rename(root / "other.pub")
        (root / "cosign.key").unlink()
        new_pair()
        run(
            "package",
            "create",
            ".",
            "--confirm",
            "--skip-sbom",
            "--signing-key",
            "cosign.key",
            "--signing-key-pass",
            pw,
        )
        run(
            "package",
            "verify",
            pkg.name,
            "--key",
            "cosign.pub",
            needle="verification complete",
        )
        run(
            "package",
            "verify",
            pkg.name,
            "--key",
            "other.pub",
            expected=1,
            needle="verification failed",
        )
        print("All three cases matched the expected results.")
