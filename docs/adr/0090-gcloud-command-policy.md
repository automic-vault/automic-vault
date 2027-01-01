# ADR 0090 — Classify reviewed gcloud credential reads

Status: accepted

## Decision

Replace the initial Unknown classification in [ADR 0082](0082-gcloud-isotope-custody.md)
for exact invocations in [GcloudCommandPolicy.swift](../../src/menu-helper/Sources/MenubarHelperCore/GcloudCommandPolicy.swift).
The native Isotope supplies the original argument vector for a single account’s
`keys` request. The existing Gate Client, Target, Launcher, Global Value and
Authorization Record checks still apply. Save, refresh-token replacement and
delete continue to require the separate approved mutation transaction.

The catalog adapts IrnBru’s Google Cloud policy to the
[594.0.1 Isotope](https://github.com/automic-vault/gcloud/tree/v594.0.1).
Review command paths and options against the pinned SDK’s static completion tree
and implementation when updating the Isotope. A verb alone cannot establish
Read Only. For example, `services api-keys get-key-string` returns a credential.

- Read Only covers reviewed inventory and metadata requests. A list can still
  return private resource information. Allow output formats only on the reviewed
  commands and only with the listed values. Treat bare invocations as capable
  of returning full resources because the Isotope accepts saved `core/format`
  and `core/default_format` settings. Instance, Cloud Run service, function and
  cluster lists require an explicit `--format=value(name)` to override these
  settings. Leave instance lifecycle operations Unknown because starting an
  instance can also return its full resource.
- Write Access also covers the listed changes to projects, services,
  Secrets in Google Secret Manager and Google OAuth revocation. Existing
  Launcher policies apply to newly recognized operations.
- Secret Disclosure covers reviewed credential outputs, including access to a
  Secret Manager version and populating kubeconfig with cluster credentials.
- Unmatched commands, extra operands, unreviewed options, repeated options and
  ambiguous forms remain Unknown. No Access Level can authorize them automatically.

Temporary Access Grants remain unavailable for this gate. Classifying a command
does not change which credentials the Isotope may request or weaken its startup
restrictions.
