# Verifying releases and images

Every release binary and every published image is signed in CI with [cosign](https://docs.sigstore.dev/cosign/) keyless signing. No long-lived key exists: GitHub Actions proves which workflow ran, and Sigstore records the signature in its public transparency log. You check two things: the **OIDC issuer** (GitHub Actions) and the **certificate identity** (this repository's `rust.yml` workflow, at a release tag or at `main`).

| | Value |
|---|---|
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Identity of a release (binaries, `:latest`, `:X.Y.Z`) | `^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/tags/v[0-9][0-9A-Za-z.+-]*$` |
| Identity of `:edge` (from `main`) | `^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/heads/main$` |

The identities are regular expressions for `--certificate-identity-regexp`. To accept one release only, use `--certificate-identity https://github.com/keyxmakerx/palisade/.github/workflows/rust.yml@refs/tags/vX.Y.Z` instead. Use cosign 3 or later; older versions may not read the bundles.

## What a release holds

| Asset | What |
|---|---|
| `palisade-x86_64`, `palisade-aarch64`, `palisade-armv7l` | Static Linux binaries; the name matches `uname -m` |
| `clamctl-linux-amd64`, `-linux-arm64`, `-darwin-amd64`, `-darwin-arm64`, `-windows-amd64.exe`, `-windows-arm64.exe` | The [CLI](CLI.md) |
| `get-palisade.sh` | Downloads and checks the binary for this host (below) |
| `SHA256SUMS` | The SHA-256 of every other asset |
| `NAME.sigstore.json` | The cosign bundle (signature, certificate, log entry) for `SHA256SUMS`, `get-palisade.sh` and each binary |
| `NAME.sha256` | One binary's SHA-256, as older instructions use |
| `palisade-ARCH.cdx.json`, `clamctl.cdx.json` | CycloneDX SBOMs: the crates or Go modules in each binary |

GitHub also holds build provenance for each binary, `SHA256SUMS` and `get-palisade.sh`, and an SBOM attestation for each binary. CI runs `cargo deny` on the Rust dependencies, `govulncheck` on clamctl and Trivy on the images before anything is published.

## A binary, the easy way

`get-palisade.sh` runs on any Linux shell (dash, busybox ash, bash) with `curl` or `wget`:

```sh
curl -fsSLO https://github.com/keyxmakerx/palisade/releases/latest/download/get-palisade.sh
sh get-palisade.sh            # or: sh get-palisade.sh vX.Y.Z
sudo install -m 0755 "palisade-$(uname -m)" /usr/local/bin/palisade
```

It downloads `SHA256SUMS` and `palisade-$(uname -m)`, checks the binary against `SHA256SUMS` (with `sha256sum`, `shasum` or `openssl`) and deletes it on a mismatch. If `cosign` is installed, it first checks the signature on `SHA256SUMS` with the release identity above and stops if that fails. Without cosign it says so and prints the `gh attestation verify` command to run instead. `PALISADE_REQUIRE_SIGNATURE=1` makes it stop when cosign is missing. It prefers `curl`. Some busybox builds of `wget` do not check TLS certificates, so without cosign it refuses busybox `wget` unless you set `PALISADE_INSECURE_OK=1`. It installs nothing itself.

## A binary, by hand

```sh
a=$(uname -m)
base=https://github.com/keyxmakerx/palisade/releases/latest/download
curl -fLO "$base/palisade-$a" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/tags/v[0-9][0-9A-Za-z.+-]*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
grep " palisade-$a\$" SHA256SUMS | sha256sum -c -    # must print OK
```

One file with its own bundle (the same for `clamctl-*` and `get-palisade.sh`):

```sh
curl -fLO "$base/palisade-$a.sigstore.json"
cosign verify-blob --bundle "palisade-$a.sigstore.json" \
  --certificate-identity-regexp '^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/tags/v[0-9][0-9A-Za-z.+-]*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "palisade-$a"
```

With the GitHub CLI instead of cosign (build provenance, then the SBOM):

```sh
gh attestation verify "palisade-$a" --repo keyxmakerx/palisade --signer-workflow keyxmakerx/palisade/.github/workflows/rust.yml
gh attestation verify "palisade-$a" --repo keyxmakerx/palisade --predicate-type https://cyclonedx.org/bom
```

## Images

```sh
# :latest and :X.Y.Z (releases)
cosign verify ghcr.io/keyxmakerx/palisade:latest \
  --certificate-identity-regexp '^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/tags/v[0-9][0-9A-Za-z.+-]*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# :edge (main)
cosign verify ghcr.io/keyxmakerx/palisade:edge \
  --certificate-identity-regexp '^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# build provenance
gh attestation verify oci://ghcr.io/keyxmakerx/palisade:latest --repo keyxmakerx/palisade
```

The signature and provenance cover the multi-arch image (the digest a tag points to). Each platform's image also has an SPDX SBOM attestation. Find the platform digest with `docker buildx imagetools inspect ghcr.io/keyxmakerx/palisade:latest`, then:

```sh
gh attestation verify oci://ghcr.io/keyxmakerx/palisade@sha256:PLATFORM_DIGEST --repo keyxmakerx/palisade --predicate-type https://spdx.dev/Document/v2.3
```

A tag can move; a digest cannot. `cosign verify` prints the digest it checked. To be sure you run that image, pull `ghcr.io/keyxmakerx/palisade@sha256:...`.
