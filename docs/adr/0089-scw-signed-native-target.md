# ADR 0089 — Isolate the signed Scaleway CLI behind a native launcher

Status: proposed

## Context

Reviewed scaleway/scaleway-cli v2.69.0 at
`647c39a7ef9949c29b67d8b449c109ceb0bddb21`. The terminal client merges
configuration with environment credentials. In cmd/scw/main.go, dispatchPlugin
can run scw-instance from PATH before the built-in command is selected.
The k8s pool helper can forward credentials. Config dump, init, debug and
template support make general environment injection unsuitable.

## Decision

Follow [ADR 0060](0060-doctl-signed-native-target.md) for an unpatched
Apple Silicon executable. The upstream darwin_arm64 SHA-256 is
`eb94a309c769056a77abde3a402dccf6bf6b29e17362f54129760989915256ea`.
It is linker-signed. Re-sign with Developer ID team ZU76A67LGU, identifier
scw, Hardened Runtime, secure timestamp and no entitlements. The CLI and
approval service pin the exact signed bytes. Re-signing requires new pins.
Download the [published archive](https://github.com/automic-vault/scaleway-cli/releases/download/v2.69.0/cli-2.69.0.tgz)
over HTTPS and require SHA-256
`a3fe109243cdf6ab8a83621b280e11936dab178de12bea40e66d5d3b2b2e4a8f`.
Stream only bin/scw into a new file as the caller. Root copies a
bounded file to protected storage, verifies it again and refuses unmanaged
launcher collisions. The Homebrew wrapper also uses this launcher
and cannot select a different Target.

Store one SCW_CREDENTIALS record, including identifiers and selected location,
using save-if-absent-or-equal. Accept only a flat default mapping. Reject
profiles, custom endpoints and ambiguous YAML. After successful storage,
check for changes and atomically replace the file without the secret_key.
A failed migration can leave the verified launcher installed. Resolve the
failure and rerun hardening. Earlier backups or inactive profiles may still
require rotation and cleanup.

The native launcher uses a fresh environment and fixed API origin, system
PATH and an empty protected config location. Never use ambient credentials,
profiles, trust stores from the environment or proxies. The launcher requires
both the installed identity and a valid Vault record. Per [ADR 0032](0032-positive-secret-routing.md),
only instance server list, get UUID and delete UUID with optional trailing
zone are routed. The first two are reads. Delete is mutating and may also
delete volumes. The service checks the Target before authorization and
delivery. Help and version run without credentials. Unsupported commands
are rejected to avoid loading or writing unmanaged credentials.

## Limits

The Target receives credentials in memory and its process environment.
This boundary covers the installed launcher. It cannot constrain a separate
upstream CLI or recover previously exposed credentials. Review new command
paths and options against the pinned upstream before widening the catalog.

## Verification before distribution

The published signed binary has SHA-256
`e7edbc76a0c41c334b0978d10e2fcb73dca19eab7d9afb75d6b8cdc9cd5afbfd`.
Keep the upstream license with it. The repack uses the following signing
options on a copy of the verified input.

```sh
codesign --force --sign 'Developer ID Application: Max Howell (ZU76A67LGU)' \
  --identifier scw --options runtime --timestamp scw
codesign --verify --strict scw
AV_SCW_BINARY_FIXTURE="$PWD/scw" swift test --package-path src/menu-helper --filter scw
```

Use a disposable Apple Silicon Tart guest. Share the fixtures read-only, and run these checks
entirely in the guest. Use the debug CLI in its compiled Cargo profile path
for the test store and a protected /usr/local/bin/av for the launcher.

- Set AUTOMIC_VAULT_TEST_KEYCHAIN_DIR to an empty private directory.
  Run `av harden scw --yes` with a flat dummy config and network access
  for the GitHub download. Verify redaction, a 0600 config and `av doctor scw`.
  Restart with the network adapter connected only to a frame sink.
  Verify that hardening succeeds again offline.
- Pin stephrobert/feint v0.16.0 at `965e4e5f9c080a57b9121e567349acaea4ef812e`.
  Verify feint-darwin-arm64 SHA-256
  `935dd3e3e2ddfbfdb622b3590a14d74d7d1ee295f8c2286784d0b60882b569a0`.
  Run `feint serve --vm off --addr 127.0.0.1:48519`.
- Inside the offline guest only, resolve api.scaleway.com to loopback.
  Terminate TLS on 127.0.0.1 with a guest-only test certificate, require
  the dummy X-Auth-Token, and forward only to Feint using its loopback Host.
  No production endpoint override is needed in AV.
- Seed a mock instance using the pinned upstream CLI and Feint's dummy
  credentials.
  List, get and delete through /usr/local/bin/scw. Check the running-server
  conflict, power off in Feint and verify successful deletion.
- Restore plaintext in the test config and remove the test record. Require
  failure and no API requests. Repeat with a malformed record, explicit
  credentials, config and endpoint overrides. Plant a fake scw-instance on
  PATH and check it never runs. Remove the test store override and confirm
  unavailable Approval service fails without deleting the source.
- Reject a raw upstream binary, an unmanaged launcher collision and a
  writable installed Target. Destroy the guest and its trust store afterward.

The fixture does not exercise live Approval or provider IAM. Validate those
with an authorized test account before shipping this hardener in AV.
