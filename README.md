# Which Scorecard build did I just verify?

I put the Linux ARM64 build of Scorecard into a Zarf package marked AMD64. The package signature verified. So did the build provenance. Both results were correct.

The missing input was the operator’s choice of platform. My test asks for the AMD64 release **before** reading the package. It checks the recovered archive name and SHA-256 against that specific subject in the verified statement.

| What the package carried | Zarf signature | Scorecard provenance | Requested Linux AMD64 |
| --- | --- | --- | --- |
| AMD64 archive | Pass | Pass | Accept |
| ARM64 archive | Pass | Pass | Reject |

[Recorded run](results.md) · [Package definition](scorecard.zarf.yaml) · [Transfer test](scorecard_roundtrip.py) · [Platform check](check_metadata.py)

## Try the metadata check first

From the repository root, with Python 3.9 or later and the standard library, run the following commands.

```sh
python check_metadata.py
python -m unittest -v
```

These two commands work without the network. The first compares all six checksums with the subjects of the [Scorecard v5.7.0 release](https://github.com/ossf/scorecard/releases/tag/v5.7.0). A duplicate, missing entry or changed digest exits with status 1. The tests also check that ordering is irrelevant and that renaming the ARM64 payload cannot satisfy the AMD64 check.

The comparison reads the payload without authenticating it. For signature verification, use the transfer test below.

## Repeat the signed transfer

I used [Zarf v1.1.1](https://github.com/zarf-dev/zarf/releases/tag/v1.1.1) and [slsa-verifier v2.7.1](https://github.com/slsa-framework/slsa-verifier/releases/tag/v2.7.1) on Windows AMD64. The [upstream workflow at this tag](https://github.com/ossf/scorecard/blob/v5.7.0/.github/workflows/goreleaser.yaml#L85-L115) pins that version. The [successor verifier](https://github.com/slsa-framework/verifier) uses a different CLI.

Supply paths to trusted copies of both tools. The download step retrieves two release archives, about 54 MB in total, and checks their digests. It never runs either Scorecard binary.

```sh
python fetch_assets.py scorecard
python scorecard_roundtrip.py --zarf /path/to/zarf --verifier /path/to/slsa-verifier --assets assets
```

Run in an interactive terminal. Enter the printed throwaway value twice when Zarf generates a temporary test key. Never use an existing key or password for this exercise.

The script signs both packages locally, verifies them, reads back the three files in each component, and checks their bytes. It runs the upstream verifier with the expected source repository and tag. Finally it checks the selected platform. A second control asks for the wrong tag. The temporary directory and test key are discarded when the run finishes.

## Other checks

| Question | Command |
| --- | --- |
| Can two SBOMs with the same package count describe different executables? | `python fetch_assets.py sboms` then `python check_pair.py` |
| Do the Windows executable bytes match the manifest? | `python fetch_assets.py binaries` streams about 398 MB without saving the binaries |
| What happens with no signature, a matching key or a different key? | `python check_zarf_cli.py /path/to/zarf --signed` |
| How does an explicit manifest list compare with a recursive wildcard? | `python manifest_selection.py /path/to/zarf` |
| What does the upstream verifier try to fetch in a fresh profile? | After downloading Scorecard, run `python check_trust_refresh.py /path/to/slsa-verifier assets` |

The last test gives the child process an unreachable HTTP(S) proxy. It revealed a trust metadata refresh. A fully disconnected deployment and keyless GitHub Actions signing are still untested.

The two metadata files in this repository are unmodified Scorecard release assets. [Results and source links](results.md) include their hashes, the Windows observations and a small [CLI help draft](zarf-verify-help.patch). The draft is local to this project. No upstream PR has been submitted.
