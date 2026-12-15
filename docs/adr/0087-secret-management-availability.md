# ADR 0087 — Require When Unlocked Keychain access for Secret management

## Decision

Listing Secret Names, previewing sources and starting Secret mutations require
When Unlocked Keychain access and a complete inventory. This applies even to
empty stores and Secrets marked Available While Locked. A filtered inventory
could hide a Project Value or a local and synchronized conflict. The ability
to administer the vault should not depend on unrelated Secrets.

Read a fixed, non-sensitive byte from a dedicated local, device-only When
Unlocked item in the private Data Protection Keychain access group. Create the
item only on an exact miss, then verify it by reading the data, including after
a concurrent insertion. Never cache the result. This tests protection class
availability at inventory time. The screen can lock before Keychain protection
engages and the Mac may lock again during an operation.

The check grants no authority. It changes neither Approval nor any Secret's
availability. Forward repair of previously journaled operations still needs
complete inventory and can finish without starting a new management request.
[Secret Use](../domain-language.md#secret-use) retains the separate guarded
fallback in [ADR 0077](0077-optional-secret-synchronization.md).

## Verification

With an entitled test build and an isolated store, compare empty, Available
While Locked only, and mixed inventories. Wait for a When Unlocked data read
to fail with -25308 before checking listing, preview, save and deletion.
All must fail. Verify authorized use of a local Available While Locked Value
without synchronized items, then unlock and repeat management checks.
