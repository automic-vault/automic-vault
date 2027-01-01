# ADR 0091 — Classify built-in GitHub CLI extension management

Status: accepted

## Decision

Apply [ADR 0002](0002-authorization-gates-and-policies.md) to the GitHub CLI
Isotope's original arguments. The [keyring bridge](https://github.com/automic-vault/gh-cli/blob/0960394ac0fa606a1053927bd317033e1b401435/internal/keyring/keyring_darwin.go#L187-L190)
retains those arguments even when an alias expands in process. Only exact,
runnable built-ins qualify. The reviewed [command definitions](https://github.com/automic-vault/gh-cli/blob/0960394ac0fa606a1053927bd317033e1b401435/pkg/cmd/extension/command.go)
are consistent for these forms in 2.100.0-1 and 2.108.0.

- Listing installed extensions or aliases is Read Only. The built-in group
  spellings are `extension`, `extensions`, `ext` and `alias`. Accept only
  `list` or `ls` with no further arguments.
- Installing one remote `OWNER/gh-NAME` with an optional simple `--pin`, or
  upgrading one named extension, is a System Write. Both can place executable
  code where another Launcher may later run it. A pin selects a version and
  does not establish trust in that code.
- Other forms remain Unknown, including local paths, URLs, forced or bulk
  upgrades, user-defined aliases and extension execution.

Existing Write Access, including an applicable Temporary Access Grant, can
therefore authorize these installations. Local Write cannot. An Unknown only
Denial Threshold no longer blocks the reviewed forms. This decision governs
GitHub credential use and does not mediate unauthenticated filesystem changes.
