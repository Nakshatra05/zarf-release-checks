"""Check the manifest selection example discussed in zarf-dev/zarf#2814.
Only local files are used. Nothing is deployed, pushed, or changed in Zarf.
"""

import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

if len(sys.argv) != 2:
    sys.exit("Pass a verified Zarf v1.1.1 CLI path.")
cli = Path(sys.argv[1]).resolve()
paths = ["manifests/service.yaml", "manifests/nested/worker.yaml"]
template = """apiVersion: zarf.dev/v1beta1
kind: ZarfPackageConfig
metadata:
  name: manifest-selection
  version: 0.1.0
  uncompressed: true
components:
  - name: demo
    manifests:
      - name: settings
        namespace: default
        files:
"""
with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp)
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper()
        in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC", "PATHEXT", "WINDIR")
    }
    env.update(HOME=tmp, USERPROFILE=tmp, ZARF_CACHE=str(home / "cache"), NO_COLOR="1")

    def invoke(*argv):
        p = subprocess.run(
            [cli, *argv],
            cwd=tmp,
            env=env,
            capture_output=True,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
        )
        out = re.sub(r"\x1b\[[\d;]*m", "", p.stdout + p.stderr)
        return p.returncode, out.replace(tmp, ".").replace(tmp.replace("\\", "/"), ".")

    rc, version = invoke("version")
    if rc or "v1.1.1" not in version:
        sys.exit("Use Zarf v1.1.1 to replay this observation.")
    for path in paths:
        f = home / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + f.stem + "\n"
        )
    for name, files in [
        ("explicit", paths),
        ("recursive pattern", ["manifests/**/*.yaml"]),
    ]:
        (home / "zarf.yaml").write_text(
            template + "".join("          - " + f + "\n" for f in files)
        )
        rc, out = invoke("package", "create", ".", "--confirm", "--skip-sbom")
        print(name, "exit", rc)
        if rc:
            print(out.splitlines()[-1][:440])
            if name == "explicit":
                sys.exit(1)
        else:
            (package,) = home.glob("zarf-package-*.tar")
            with tarfile.open(package) as outer:
                metadata = outer.extractfile("zarf.yaml").read().decode()
                print(
                    "Manifest names recorded",
                    [p for p in paths if Path(p).name in metadata],
                )
                with tarfile.open(
                    fileobj=outer.extractfile("components/demo.tar")
                ) as component:
                    print("Packaged files", [m.name for m in component if m.isfile()])
            package.unlink()
