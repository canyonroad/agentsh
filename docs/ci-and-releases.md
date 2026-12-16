# CI and Releases (Plan)

## CI (feature branches + main)

Goals:
- Catch regressions early: `go test ./...` + `make smoke`
- Keep it fast and deterministic

Implementation:
- GitHub Actions workflow on:
  - `pull_request` (feature branches)
  - `push` to `main`
- Cache the repo-local Go caches used by `Makefile` / `scripts/smoke.sh`:
  - `.gocache`, `.gomodcache`, `.gopath`

Current workflow:
- `.github/workflows/ci.yml`

## Releases (tags)

Desired outputs:
- Archives (at minimum): `.tar.gz` for Linux/macOS with:
  - `agentsh`
  - `agentsh-shell-shim`
- OS packages:
  - Debian/Ubuntu: `.deb`
  - RHEL/Fedora: `.rpm`
  - Alpine: `.apk` (requires a musl-compatible binary; `CGO_ENABLED=0` static Go builds should be fine)

Suggested approach: GoReleaser + nfpm
- Use GoReleaser to:
  - Build `agentsh` and `agentsh-shell-shim` per target
  - Produce `.tar.gz` archives
  - Produce `.deb/.rpm/.apk` via nfpm (no postinst actions at first; packages should not automatically replace `/bin/sh`)

Workflow shape:
1) `push` tags `v*` triggers a `release.yml` workflow
2) Build matrix for `linux/amd64`, `linux/arm64` (and optionally `darwin/amd64`, `darwin/arm64`)
3) Upload artifacts to the GitHub Release

Current files:
- `.github/workflows/release.yml`
- `.goreleaser.yml`

Open decisions before implementing packages:
- Install locations:
  - likely `/usr/bin/agentsh` and `/usr/bin/agentsh-shell-shim`
- Configuration:
  - ship a sample config under `/etc/agentsh/` (or only in the repo)
- Services:
  - whether to ship a systemd unit (probably later)
- Shim activation:
  - do *not* auto-replace `/bin/sh` in packages; provide `agentsh shim install-shell --root /` with explicit `--i-understand-this-modifies-the-host`
  - for non-interactive enforcement (e.g., sandbox platforms), add `--force` which writes `/etc/agentsh/shim.conf` with `force=true`

## Verifying release assets

Each release publishes `checksums.txt` plus a keyless cosign signature bundle
(`checksums.txt.bundle`) and GitHub build-provenance attestations for the
release artifacts.

```bash
# Verify the checksum signature (Fulcio/Rekor keyless, GitHub Actions OIDC)
cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity-regexp '^https://github.com/canyonroad/agentsh/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# Verify checksums
sha256sum -c checksums.txt

# Verify build provenance for an individual artifact
gh attestation verify agentsh_<version>_linux_amd64.deb --repo canyonroad/agentsh
```
