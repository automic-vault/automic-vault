# ADR 0087: Use live code evidence for a running app's main executable

Status: accepted

Refines [ADR 0033](0033-targeted-app-launcher-validation.md) for one case and
extends the live-execution integrity boundary of
[ADR 0066](0066-live-helper-executable-validation.md) to it.

## Context

Resolving an ordinary app Launcher hashes the app's whole main executable, for
every architecture. An SSH signature resolves the client's ancestry when the
request arrives and at five later checkpoints, so the same file is hashed six
times. Claude Code ships as a nested app with a 318 MB main executable, which
makes each resolution take 0.8 to 1 second
([issue 454](https://github.com/automic-vault/automic-vault/issues/454)).

The checkpoints are required. ADR 0044, ADR 0048, and ADR 0069 rule out
dropping one or reusing an earlier result. The cost has to come out of the
check itself.

When the app's main executable is the process being identified, the resolver
has already validated that process. Hashing the file again only proves that
pages macOS checks on access are also intact on disk.

## Decision

For an app candidate of a live process, first try to prove the app from that
process. All of these must hold:

1. The process satisfies `LauncherRuntimeProtection.allowsSecretGateAccess`.
2. Fresh live validation of the process succeeds and yields a CDHash.
3. The app passes `SecStaticCodeCheckValidity` with `kSecCSStrictValidate`,
   `kSecCSDoNotValidateResources`, and `kSecCSDoNotValidateExecutable`. This
   still validates the signature, CodeDirectory, Info.plist, and requirements.
4. The app's CDHash equals the live CDHash.
5. A second fresh live validation yields the same CDHash.
6. PID, nonzero PID version, start time, effective user, and audit session are
   unchanged across steps 2 to 5.

If any condition fails, the resolver performs the complete ADR 0033 validation.
A failure means the app is unproven by this route. It neither rejects the app
nor grants identity.

No result is cached. Every checkpoint repeats the whole sequence.

These keep full static validation:

- a Verified Launcher Helper's parent app, which may not be running
- an app resolved after live validation of its process failed
- Launcher Bundle enrollment
- pre-execution Target verification

## Consequences

This accepts for a running app main executable the two differences that
ADR 0066 accepts for a running helper:

- A damaged executable page that has not been read no longer fails validation.
  macOS kills the process when it reads the page.
- Damage to an architecture that is not running no longer fails validation.

A universal app running under Rosetta keeps the full hash, because its live
CDHash does not match the native architecture that the disk check selects.

The check authenticates the running execution. It does not certify every byte
on disk.

The first condition matters because the boundary relies on macOS enforcing
signed pages. `disable-executable-page-protection`, `get-task-allow`, and a
missing Hardened Runtime all weaken that enforcement and all keep the full hash.
JIT, unsigned executable memory, and disabled library validation do not stop
macOS from rejecting a damaged signed page. A test covers that combination,
which Claude Code ships.

This route omits the resource-seal lookup for the main executable. For a main
executable, that lookup did not detect a corrupt or missing `CodeResources`
file in local tests, so both routes accept those bundles. The main executable's
integrity comes from its own signature. Helper membership checks are unchanged.

## Validation

Both validators ran against a signed universal app while it was executing,
after one change to its bundle:

| Change | Full static validation | Live route |
| --- | --- | --- |
| None | accept | accept |
| `CodeResources` corrupt or missing | accept | accept |
| Unrelated resource changed or added | accept | accept |
| Info.plist corrupt or missing | reject | unproven |
| Bytes appended to the executable | reject | unproven |
| Inactive architecture damaged | reject | accept |
| Unread executable page damaged | reject | accept |

The last row used a copy of the Claude Code app with the original still
running. Swift tests cover another app, path replacement, process exit, a
helper process, changed signed metadata, ineligible runtime postures, and kernel enforcement of damaged
pages.

`sshAgentAncestry` was timed in release builds from inside a Claude Code
session in the Claude desktop app, on an Apple M5 running macOS 26.6. Each run
made 12 resolutions, and the builds alternated for two rounds:

| Build | Median per resolution | Range |
| --- | ---: | ---: |
| 5.0.0 | 1028 ms, 918 ms | 873–1123 ms |
| This change | 33 ms, 34 ms | 31–45 ms |

Both builds resolved the same four ancestors and the same Launchers. These
measure one resolution, not a complete SSH authentication.
