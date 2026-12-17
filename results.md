# Run notes

Windows AMD64 · 18 December 2026 (IST) · Python 3.12 · Zarf v1.1.1

## Scorecard v5.7.0

The two runs used the same temporary signing key. The outer architecture was AMD64 in both cases. Each package contained one compressed Linux archive, the checksum file and the original provenance bundle. I compared those three files byte for byte before running the upstream verifier on the recovered copy.

Selected terminal output, with key generation prompts omitted:

```text
Zarf v1.1.1 | Scorecard v5.7.0 | slsa-verifier v2.7.1
Connected run. Local package key. Target Linux AMD64.

scorecard_5.7.0_linux_amd64.tar.gz | 28367080 bytes
SHA-256 3b08ec0a8681806c3e744ec9210742a502c7d66f06f25523b70f7128738235d3
Zarf key verified | 3 files identical | upstream SLSA verified
Builder https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.1.0
Linux AMD64 selection: ACCEPT
Control for unexpected source tag v5.7.1: REJECT

scorecard_5.7.0_linux_arm64.tar.gz | 25846532 bytes
SHA-256 4e1e472e629689aff5877ddf160e3df0d0bc9a94694342d91b17a5f3f83581e2
Zarf key verified | 3 files identical | upstream SLSA verified
Builder https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.1.0
Linux AMD64 selection: REJECT
ARM64 bytes with the expected AMD64 name: REJECT
```

The last control passes the ARM64 digest to the selection function under the expected AMD64 name. It exercises that function alone. No upstream release was modified.

| Original [Scorecard assets](https://github.com/ossf/scorecard/releases/tag/v5.7.0) | SHA-256 |
| --- | --- |
| [scorecard_checksums.txt](scorecard_checksums.txt) | `626e9220f58f57ab9a3cd133378b67669a50b71ee6ffba675a58c41434710fef` |
| [multiple.intoto.jsonl](multiple.intoto.jsonl) | `48d23800c75ae60d68e6e081f1f91203253417e30c11b161766be1ccf9ac5dd6` |

The connected verifier accepted source `github.com/ossf/scorecard` and tag `v5.7.0`. In a fresh profile with the proxy set to an unreachable loopback endpoint, the same AMD64 input exited 1 during a TUF refresh for `https://tuf-repo-cdn.sigstore.dev/10.root.json`. This identifies the first dependency observed in that setup. It does not establish which other network requests a clean machine would make.

## Zarf v1.1.1 on Windows

Each [published SBOM](https://github.com/zarf-dev/zarf/releases/tag/v1.1.1) had 551 package entries and a file named `zarf.exe`. Each document passed its own checksum. Matching the executable bytes to the digest inside the corresponding SBOM gave these results.

| Executable | AMD64 SBOM | ARM64 SBOM | Measured SHA-256 |
| --- | --- | --- | --- |
| AMD64 | Match | Mismatch | `c374da22021bf7faf3832f14a26cb7a02958257c7ffa5609105909fc75ec3354` |
| ARM64 | Mismatch | Match | `68cafea9ebb3f56327d9766c1cfe646451c9cb4107b6fdc65d8f83c71b7c6215` |

Appending a space to an in-memory SBOM copy changed the document digest while leaving its JSON values intact. The [pair test](check_pair.py) checks the document hash before reading its file record. It uses release checksums as its reference. The separate binary download check computes each digest from the byte stream. These tests do not authenticate the publisher of the checksum list.

### Package verification

| One-file package | CLI exit | Observation |
| --- | --- | --- |
| Unsigned, no key | 1 | package is not signed |
| Signed, matching public key | 0 | verification complete |
| Signed, different public key | 1 | verification failed |

The [help example](https://github.com/zarf-dev/zarf/blob/v1.1.1/src/config/lang/english.go#L466-L477) suggests checksum-only verification. The [command](https://github.com/zarf-dev/zarf/blob/v1.1.1/src/cmd/package.go#L2326-L2332) sets `VerifyAlways` and the [signing test](https://github.com/zarf-dev/zarf/blob/v1.1.1/src/test/e2e/12_package_signing_test.go#L39-L52) expects unsigned input to fail.

The [help-only patch](zarf-verify-help.patch) replaces that example with a keyless verification command. I checked that it applies and reverses cleanly against [the source at b44c980](https://github.com/zarf-dev/zarf/blob/b44c980874f728f75be569a607feff165f6b8a65/src/config/lang/english.go#L466-L477). The draft has not been compiled, run through documentation generation or submitted upstream.

### Manifest selection

The [Windows reproduction](manifest_selection.py) used two ConfigMaps in different directories. Listing the paths explicitly produced a package with both files. The pattern `manifests/**/*.yaml` failed at file lookup with exit 1. This was the case discussed in [Zarf #2814](https://github.com/zarf-dev/zarf/issues/2814). It is a version- and platform-specific observation.
