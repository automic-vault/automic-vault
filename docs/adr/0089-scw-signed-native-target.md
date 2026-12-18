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
The local staged input AV_SCW_SIGNED_BINARY is untrusted. Root copies a
bounded file to protected storage, verifies it again and refuses unmanaged
launcher collisions. A signed distribution has not been published.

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
