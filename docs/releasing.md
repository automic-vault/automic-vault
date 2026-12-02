# Releasing Automic Vault

`scripts/publish.sh` starts `.github/workflows/release.yml` and waits
for it. The DMG is built only by GitHub Actions. Never replace an existing
release asset; a correction is a new patch release.

The publishing script uses Codex to choose the next semantic version and draft
release notes from the changes since the latest release. Codex runs read-only,
without the invoking process's environment, and treats repository content as untrusted.
It also reviews installed-artifact, persistence, protocol, and schema revisions,
including the CLI install and Homebrew stub revisions, and applies any missing
numeric increments before creating the release commit.
The script updates `Cargo.toml` and `Cargo.lock`, commits and pushes that exact
release commit to the current release branch, then dispatches the workflow. The
workflow signs and notarizes the app, staples the notarization ticket, creates SHA-256 checksums
and an SPDX SBOM, attests the final DMG, and creates a draft GitHub release.
After a human approves publication in `publish.sh`, the script publishes the
draft and updates the local Homebrew tap. The website resolves its download
URLs directly to the latest GitHub release asset. Third-party Actions, the Rust
toolchain, `create-dmg`, and the Syft SBOM generator are pinned.

Publishing requires Tart with `tart exec` support. Before publication, the
script boots a disposable clone of a pinned Cirrus Labs macOS Sonoma image (14.4 or later),
mounts the verified draft DMG read-only, and requires the app to stay running
for five seconds. The VM has no clipboard or audio sharing, outbound IPv4 is
blocked, and the clone is deleted after the check.

## One-time GitHub setup

Create a GitHub Actions environment named `release`. Protect it with required
reviewers. If deployment branch rules are available, allow `main` and any active
`vMAJOR.MINOR` maintenance branches.

Enable immutable releases:

```sh
gh api \
  --method PUT \
  -H "X-GitHub-Api-Version: 2026-03-10" \
  repos/automic-vault/automic-vault/immutable-releases
```

After that succeeds, record the one-time assertion on the protected
environment:

```sh
gh variable set IMMUTABLE_RELEASES_ENABLED \
  --repo automic-vault/automic-vault \
  --env release \
  --body true
```

The built-in Actions token deliberately has no repository-administration
permission, so the workflow checks this assertion before building. Immediately
after publication it verifies through the release API that GitHub actually
marked the release immutable. Do not set the variable before enabling the
repository setting.

### Environment secrets

Add these secrets to the `release` environment:

| Name | Value |
| --- | --- |
| `MACOS_DEVELOPER_ID_P12_BASE64` | Base64 of the Developer ID Application certificate and private key exported as a password-protected `.p12` |
| `MACOS_DEVELOPER_ID_P12_PASSWORD` | Password chosen while exporting that `.p12` |
| `APPLE_PASSWORD` | App-specific password for that Apple ID, not the normal account password |

Set them interactively so values do not enter shell history:

```sh
gh secret set SECRET_NAME \
  --repo automic-vault/automic-vault \
  --env release
```

To prepare the binary values on macOS:

```sh
base64 <DeveloperIDApplication.p12 | pbcopy
```

Paste that value into `MACOS_DEVELOPER_ID_P12_BASE64`.

### Environment variables

The provisioning profile, Apple account name and team identifier, and PostHog
project key are not secrets. The profile and PostHog key are embedded in the
distributed app.

Add them as non-secret variables on the `release` environment:

```sh
base64 <Automic_Vault_Developer_ID.provisionprofile |
  gh variable set MACOS_PROVISIONING_PROFILE_BASE64 \
    --repo automic-vault/automic-vault \
    --env release

gh variable set APPLE_USERNAME \
  --repo automic-vault/automic-vault \
  --env release \
  --body APPLE_ID_EMAIL

gh variable set APPLE_TEAM_ID \
  --repo automic-vault/automic-vault \
  --env release \
  --body TEAM_ID

gh variable set POSTHOG_API_KEY \
  --repo automic-vault/automic-vault \
  --env release \
  --body PROJECT_KEY
```

## Publish a release

Run from a clean `main` or `vMAJOR.MINOR` checkout matching its remote branch:

```sh
scripts/publish.sh
```

Pass `--version X.Y.Z` to require a particular version while still using Codex
to write and validate the release notes. If a workflow fails after its release
commit was pushed, fix and push the release branch, then pass that same version to retry
without creating another version bump. An existing draft may be resumed;
`--version` rejects an already published release before any website or Homebrew
update. If interrupted after publishing the draft, use `--finish-version X.Y.Z`
to finish the latest immutable release's scanner upload and Homebrew cask update.

The script prints Codex's selected version and release notes, updates the Cargo
version metadata and any required internal revisions, pushes the resulting
release commit, then dispatches that exact release-branch commit. It waits for the
workflow, verifies that the result is a draft targeting that commit, checks the
updater against the draft, and launches the draft app on macOS Sonoma 14.4 or later. Only then
does it print the draft URL and ask `release y/n?`. Answering `y` publishes the
draft, verifies that GitHub made it immutable, then updates and pushes the local
Homebrew tap. Answering anything else leaves the draft unpublished. Draft
creation never updates Homebrew. The website download redirects to GitHub's
latest published release independently of this script.

The run fails if the local release branch differs from its remote, a maintenance
branch does not match the version's major and minor components, Codex returns an
invalid or non-increasing version, the tag or release already exists, required
configuration is missing, or immutable releases are disabled.

## Verify

Download the release assets and verify the final DMG:

```sh
gh attestation verify Automic-Vault-X.Y.Z.dmg \
  --repo automic-vault/automic-vault \
  --signer-workflow \
    automic-vault/automic-vault/.github/workflows/release.yml

shasum -a 256 -c SHA256SUMS
xcrun stapler validate Automic-Vault-X.Y.Z.dmg
```

The release page must show the release as immutable and the local Homebrew tap
must contain the release digest. Do not delete or replace the release to correct
a problem; publish a new patch release.
