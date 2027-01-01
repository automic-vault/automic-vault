# Automic Vault Architecture

Automic Vault is a local authority system for developer credentials and controlled developer operations. It protects Secrets in custody, mediates their application, and gates sensitive execution at the Local Execution Boundary.

The [domain language](domain-language.md) is authoritative. The ADRs in [`docs/adr`](adr) record the decisions behind this architecture.

This document describes shipped av4 behavior. The av5 rewrite's explicit
departures are scoped in [ADR 0081](adr/0081-av5-versioned-security-boundaries.md).
In particular, av5 removes persistent authorization recording and adds companion
Macs without moving enforcement off the originating Mac. av4 is unchanged.

## Principles

### The Mac enforces authority

The Mac stores Secrets, verifies identities, evaluates policy, records decisions, and releases credentials. A companion device may carry a user's Approval response. It cannot release a Secret or execute a Target.

When iPhone Approval is enabled for a Mac, every human Approval—including an
Approval required to broaden durable authority—is carried by an eligible
iPhone unless the user separately enabled Touch ID Approval. The Mac never
exposes a pointer- or keyboard-driven allow action. Losing relay or phone
availability fails closed and does not enable another Approval surface.

### Security uncertainty fails closed

Unknown operation risk requires Approval. Missing or invalid identity, integrity, request data, Secret matching, or required record persistence denies the request. No failure path grants broader access.

Gate Clients authenticate the approval service before activating their XPC
connection, as specified in [ADR 0086](adr/0086-approval-service-peer-identity.md).

### Authority stays narrow

Policies bind a Gate and Verified Launcher. Approval binds one complete request and process. Blessings bind exact script contents and a complete declaration.

Temporary Access Grants bind one Tool-specific Authorization Gate, one Verified
Launcher and accepted runtime posture, and one Agent Task Context for a fixed
ten-minute active-time budget. The user may suspend the countdown, which also
suspends the grant's authority, and resume with the frozen remainder. Agent Task
Context narrows matching but is not identity or a security boundary.

Optional Retained Launcher Provenance binds one Authorization Gate, one Verified
Launcher, and one exact live process execution. It preserves attribution after
ancestry loss; it does not preserve an Authorization Decision.

### The system is zeroconf above its boundary

Developer tools and agent harnesses use their existing commands. Automic Vault discovers and hardens integrations beneath that interface. Configuration remains where user intent or a security tradeoff requires it.

## Bounded contexts

### Exposure Detection

Detectors inspect the developer environment without changing it. A Scan produces Findings for supported Exposures and Hazards. It cannot certify the whole environment.
Detectors do not initiate Secret Use, invoke configured credential helpers, or
cross an Authorization Gate. They may run trusted configuration-only plumbing
that cannot apply or disclose a Secret. When passive evidence cannot establish
runtime behavior, the Detector reports a Hazard rather than performing the
protected operation.

[`src/isotopes/detectors/metadata.json`](../src/isotopes/detectors/metadata.json)
defines each Detector's watch paths, periodic-scan requirement, and remediation
text, keyed by its registered name. The catalog is embedded in the executable.
Detector Markdown is presentation-only; changing its headings or formatting
cannot change monitoring coverage or machine-readable remediation.

PATH Findings recognize narrowly validated command directories inside installed
vendor applications, relying on macOS App Management rather than Unix write
permissions alone. The app executable and every file in the command directory
must validate; uncertain cases retain the Finding. This diagnostic exception
grants no authority and does not certify unrelated bundle resources. See
[ADR 0078](adr/0078-sealed-application-path-directories.md).

### Tool Hardening

The Homebrew Hardener is deprecated. Its dedicated Detector is retired; Scan
no longer recommends Homebrew hardening. Existing installations retain their
Execution Gate, ownership protections, Doctor checks, and explicit unharden
path. Deprecation does not change Authorization Policy or enforcement.

Hardeners move supported Tools into a declared Hardened State. Doctor verifies
the installed intervention and its dependencies. Installed hardening detection
does not depend on the inspecting process’s PATH; command resolution remains a
separate Doctor diagnostic, as specified by [ADR 0073](adr/0073-installed-hardening-and-path.md). An Isotope supplies an Automic
Vault-compatible build or wrapper where upstream behavior cannot support the
required boundary. Each Automic Vault-maintained Tool fork produces and
publishes its signed Isotope asset. The signed Isotopes Homebrew tap pins the
expected fork release URL and digest. A Hardener installs a tap Isotope through
its fully qualified formula when Homebrew is available unless a reviewed
Tool-specific installer owns its multi-file runtime. Without Homebrew,
executable-only Isotopes are verified against the same manifest and installed
directly into `/usr/local/bin`; Automic Vault then assumes responsibility for
their updates. Hardened Tools owns package update reporting and explicit Update actions; Doctor
continues to report broken installation and protection invariants. Reviewed multi-file distributions use a verified, root-owned
package prefix under `/opt/av/<tool>`, as specified by [ADR
0031](adr/0031-isotope-installation-selection.md). The multi-file Wrangler
Isotope uses its tap formula as an update manifest and installs directly into
that protected prefix, as specified by [ADR
0042](adr/0042-wrangler-isotope-runtime.md).

The uv Hardener installs a pinned official signed release under `/opt/av/uv`.
Its launchers register the complete operation and receive a nonce before exec.
The private keyring Gate Client must prove that its live original parent is the
registered uv execution. Each credential lookup then passes through the uv
Secret Gate and releases only the selected HTTP credential. Registration itself
grants no Secret Use. See [ADR 0046](adr/0046-uv-registered-keyring-helper.md).

The doctl Hardener repacks unpatched upstream executables with Automic Vault's
signature and pins the signed artifacts. It owns a protected Target and native
routing launcher rather than injecting into a mutable Homebrew binary. The
approval service and client verify the pinned installation before Secret
release and execution. This is pre-execution artifact verification; it is not
a live provider handshake. See [ADR 0060](adr/0060-doctl-signed-native-target.md).

The scw Hardener installs a pinned, signed repack of the official Scaleway CLI.
The native launcher uses a fixed environment for reviewed instance server
commands. It imports a single flat credential record and rejects profile,
plugin and endpoint overrides. See [ADR 0089](adr/0089-scw-signed-native-target.md).

The hcloud Hardener preserves Hetzner's pinned signed native executable in a
protected versioned installation. Its native AV launcher routes reviewed
commands and injects directly into that Target. The approval service and client
revalidate the installed artifact before Secret Application and execution; this
is pre-execution verification, not a live credential-provider handshake. See
[ADR 0059](adr/0059-hcloud-verified-vendor-target.md).

The gcloud Isotope embeds a pinned Python runtime and SDK in a signed,
root-owned bundle. Its native entry point is both Gate Client and Target;
ordinary Python interpreters cannot access its custody operations. User OAuth
login, credential loading, refresh-token replacement, and logout use AV custody.
Access tokens remain in memory, and legacy credential-file generation and ADC
export are disabled. Only Global Values are supported. The gate classifies complete credential-read
requests under [ADR 0090](adr/0090-gcloud-command-policy.md). Unreviewed
invocations remain Unknown. Conditional mutations reject stale refresh and logout
requests. The supported scope and release validation are specified in
[ADR 0082](adr/0082-gcloud-isotope-custody.md).

Hardener detection is point-in-time diagnostic state, not runtime authorization
evidence. Runtime Authorization consumes static Gate definitions and performs
the required live identity, integrity, request, policy, and recording checks at
the Local Execution Boundary.

A Hardener may instead install an unmodified vendor release when the upstream
artifact supports the boundary more safely than a package-manager build. That
path must verify the vendor and platform distribution identities, preserve
upstream code signatures, extract without executing installer scripts, install
into a root-owned non-user-writable location, and bind the Gate Client and
Target to that installed generation. Doctor verifies the resulting identity,
ownership, permissions, content manifest, and command resolution. See
[ADR 0012](adr/0012-verified-upstream-tool-releases.md).

A Hardener may bind a vendor-managed Target already installed outside Automic
Vault when protected Secrets are available only through an Automic Vault Gate
Client. Because that Target may remain user-writable and vendor-updated, its
path is never treated as integrity evidence. The gate verifies the live
process's vendor identity, signing identifier, runtime protections, arguments,
and process execution immediately before every Secret Application. Unknown
Targets and changed runtime posture fail closed. See
[ADR 0014](adr/0014-docker-credential-helper.md).

A command-aware wrapper may use a reviewed positive catalog to decide whether
an invocation may request Secret Application. Invocations outside that catalog
execute with the protected Secret removed from their environment and never
enter an Authorization Gate. This is least-authority routing before an
Authorization Request exists, not automic authorization of an Unknown
operation. See [ADR 0032](adr/0032-positive-secret-routing.md).

### Secret Custody

Automic Vault stores named opaque Secrets in the macOS Data Protection
Keychain. A Secret may contain a Global Value and Project Values. Each Secret
has one availability choice and one off-by-default synchronization choice,
shared by all its Values and independent of authorization policy. Optional
[Secret Synchronization](domain-language.md#secret-synchronization) expands
custody to iCloud Keychain and the user's trusted devices. See
[ADR 0077](adr/0077-optional-secret-synchronization.md).

### Secret source previews

`av list` retains one Secret Name per line, coloring Project Value names in a
terminal. `--json` shows selected sources as pretty-printed JSON;
`--project-directory=DIR` selects another directory. Redirected output has no color.
The dedicated `list-sources` request requires Approval even when the Verified
Launcher has Secret Name Access or Authorization History Access. The service
uses attributes-only inventory and the existing physical-directory selector;
it never loads Secret bytes. A recorded Approval precedes metadata release.
Selection failure denies the preview, with no fallback to Global Values.
See [ADR 0075](adr/0075-cli-secret-source-previews.md).

### Runtime Authorization

The protected `av git` HTTPS path registers a fixed network phase separately
from local repository operations. Its root-owned Git configuration and exact
live av/Git/HTTPS/gh chain narrow credential use at the existing gh Secret Gate.
It is deprecated and no longer installed. Existing transport use retains these
checks and emits a warning; gh hardening leaves Git configuration untouched.
See [ADR 0084](adr/0084-deprecated-git-transport.md) and the legacy boundary in
[ADR 0047](adr/0047-protected-git-https-transport.md).

Authorization Gates verify the Launcher, bind the Gate Client and Target, classify the complete operation, apply the gate's Authorization Policy, request Approval when policy cannot allow it, and enforce the Authorization Decision.

`av history` exposes the bounded local Authorization History through the signed
`av` Gate Client. The service verifies the live Launcher and requires Approval
unless that exact Verified Launcher has a separate Authorization History Access
grant in the Data Protection Keychain. Secret Name Access never satisfies this
grant. The service records the history read before returning the records, and a
recording failure denies disclosure. The default view returns the newest 50
records; `--since` requests a window of at most 30 days and is filtered before
disclosure. The CLI retrieves the complete authorized snapshot in bounded
chunks on the same XPC connection, without reauthorization or new store reads
between chunks. See [ADR 0058](adr/0058-complete-cli-history-windows.md),
[ADR 0046](adr/0046-cli-authorization-history-access.md) and
[ADR 0047](adr/0047-encrypted-rolling-authorization-history.md).

The Direct Secret Gate handles direct `av inject` requests that do not match a
Tool-specific gate. It defaults to Approval Required. A user may add a Direct
Access Rule for one exact Secret Name and Verified Launcher, knowingly allowing
that Launcher to select the Target and arguments on future requests.

The approval service loads the signed app bundle's static Gate catalog when it
starts. Missing, malformed, empty, or duplicate definitions fail startup. An
exact request for a known Tool-specific Gate remains attached to that Gate
regardless of point-in-time Hardener detection and cannot fall through to the
broader Direct Secret Gate because a diagnostic check is unavailable.

For recognized agent Launchers, the service may read `CODEX_THREAD_ID` or
`CLAUDE_CODE_SESSION_ID` directly from the live XPC peer with a bounded
`KERN_PROCARGS2` query. It accepts only one canonical UUID from exactly one
provider. This label is an Agent Task Context: same-user software can forge it,
so the live Verified Launcher remains the identity boundary.

The setuid Homebrew Gate Client is the sole transport exception: macOS withholds
its environment from the approval service. The signed, single-request brew stub
sends its own bounded provider variable over authenticated XPC. Only a verified
brew stub making a Secret-free `authorize` request at the Homebrew Execution
Gate may supply that context. The service applies the same canonical UUID and
single-provider validation, and uses that request's immutable context for grant
creation and matching, including queued requests. Live Gate Client, Launcher,
runtime, capability-ceiling, recording and release checks still apply. Missing
or invalid context disables Temporary Access Grants without changing ordinary
Approval. See [ADR 0045](adr/0045-homebrew-agent-task-context.md).

An eligible live write-request Approval can create a Temporary Access Grant
with an initial ten minutes of active countdown time through an explicit prompt
action.
The grant is limited to Write Access at the exact Tool-specific gate, Launcher
designated requirement, accepted runtime posture, provider, and task UUID. The
Direct Secret Gate, Secret mutations, Elevated Secret Application, Secret
Disclosure, Unknown operations, and unverifiable Launchers are excluded.

The Varlock plugin collects every active, statically named Automic Vault
resolver before resolution and submits one multi-Secret Authorization Request
through its signed bridge. The request binds the Varlock schema digest, the
live Varlock resolution process, its live application parent, working
directory, requested Secret Names, selected Secret Value sources, and Verified
Launcher. One Approval covers that complete request only. Dynamic Secret Names,
transient reuse, durable policy, Blessings, and Retained Launcher Provenance do
not apply. The plugin and signed bridge use exact XPC protocol version 1, first
available in Automic Vault 3.9.0; either side rejects an incompatible version.

The Secret Proxy Gate handles `av proxy`. It gives the launched Target random
Secret References rather than raw Secret values, and a separately signed proxy
helper requests each Secret only when a reference appears in an outbound public
HTTP request. Proxy Sessions and Destination Rules are memory-only. They never
create Direct Access Rules, Launcher-specific policy, Blessings, or Launcher
Endorsements.

The GPG Signing Gate receives Git's immutable signing payload through the
bundled `av-gpg` Command. `av-gpg` invokes the adjacent signed `av gpg-sign`
Target without receiving credential bytes and delegates verification to GnuPG.
`av` binds a SHA-256 digest of the bounded payload into the Authorization
Request. The menu app verifies the live Launcher,
selects the default or alternate GPG Signing Credential from Keychain-protected
Launcher Signing Credential Rules, authorizes and records the complete Local
Write request, and releases exactly that credential to `av`. The Target creates
the detached signature in memory and zeroizes its transient input buffers.
Missing alternate material, invalid OpenPGP material, recording failure, or an
unrecognized route fails closed without falling back to the default credential.
Settings accepts imported private-key material only in a temporary editor and
never displays a stored private key. The adjacent signed `av` executable derives
the corresponding public key for display and can generate an EdDSA alternate
signing key for a user-supplied name and email. Generated private-key material is
confined to the adjacent signed `av` process and the Keychain-owning menu app,
which stores it after deriving its public key.
See [ADR 0019](adr/0019-gpg-signing-gate.md).

The optional SSH Agent Gate uses a Unix socket served by the bundled signed
`av ssh-agent` Target. The helper passes a duplicate of each connected socket
over authenticated XPC. The Mac derives the local peer's execution identity from
its kernel audit token, recorded executable UUID and live endpoint ownership,
then resolves a Verified Launcher through kernel-bound original parent
executions. Terminal's root-owned Apple `login` relay may be traversed only with
both original execution links verified and matching user/audit-session endpoints.
The relay grants no authority. The peer cannot be its own Launcher. Unsupported kernels and changed
ancestry deny use. The bounded SSH authentication payload digest is bound before
authorizing. It rechecks the
peer and complete credential configuration before releasing the selected
credential’s exact Global Value. Each credential has an independent gate and
policy identity selected by the requested public-key digest. The original key
retains its legacy Secret Name and gate identity; new keys never inherit its
policy or `ssh-agent: trusted` Blessing. The helper signs in memory and returns
only the signature.
Private keys are never added to the system agent. This gate has no decision
reuse, Temporary Access Grants, or retained provenance. A live Blessed
Script may authorize a signature when its explicit `ssh-agent: trusted`
Capability matches an execution on the socket peer's verified original ancestor
chain. That exact chain is rechecked before recording and signing. A script's
empty capability ceiling suppresses automatic SSH authority from the Blessing
and Launcher policy. Settings stores the enabled state and bounded named
public-key catalog in the
Data Protection Keychain. Credential addition requires Approval and publishes
the configuration only after private material is stored. Removal first unpublishes
the key, invalidating pending requests, before deleting its Secret. Generated
Ed25519 private material stays in the signed helper and menu app, never a file.
See [ADR 0044](adr/0044-ssh-agent-gate.md),
[ADR 0048](adr/0048-ssh-agent-blessed-scripts.md), and
[ADR 0064](adr/0064-per-credential-ssh-authority.md).

### Launcher Packaging

Launcher Bundles let one unsigned Mach-O command-line tool participate as a
Verified Launcher without treating its original path as identity. The attended
app flow snapshots the selected file, applies Hardened Runtime, signs the
payload and generated app inside-out with ad-hoc signatures, and displays both
the source and final signed-payload SHA-256 values before enrollment. An attended
privileged transaction installs the completed app under
`/Applications/Automic Vault/` and its root-owned command link under
`/usr/local/bin/`.

The reviewed candidate is bound to that privileged transaction by a
deterministic SHA-256 over every relative path and file byte in the completed
bundle. The new enrollment is staged alongside the old enrollment before one
administrator-authorized install; failure removes only the staged enrollment
and restores the old system artifact inside the same privileged process.

The command link preserves the CLI's ordinary Command without becoming identity
evidence. Installation refuses to replace an unrelated entry. Doctor verifies
the exact link and reports when another installation resolves first through
`PATH`.

Enrollment in the Data Protection Keychain binds a unique generation, exact
bundle and payload code identifiers for every supported architecture, final
payload digest, designated requirement, and accepted runtime posture. On every
authorization, the service verifies the live runner or enrolled payload
representative, strict nested bundle, payload digest, and enrollment. The runner
starts the fixed payload suspended and resumes it only when its live code
identifier matches the identifiers sealed into the runner's signed code. An
exact live payload at the enrolled bundle path may represent the same Launcher
Bundle Identity after the runner exits; it does not create another Launcher
Identity or depend on Retained Launcher Provenance. Reserved Launcher Bundle
identities that are moved, changed, re-signed, unenrolled, or unverifiable are
denied before ordinary Launcher admission or Approval. See
[ADR 0013](adr/0013-launcher-bundles.md).

Developer ID-signed generations created by earlier releases retain their
persisted signing metadata and the same strict enrollment checks. Replacing one
creates a new ad-hoc-signed generation and revokes the old generation normally.

### Reviewed Automation

Script Blessings bind a canonical path, exact contents, Script Declaration,
capabilities, and optional Launcher Endorsements. Execution normally uses a
verified snapshot so file edits cannot race authorization. A user may bless a
script whose interpreter cannot execute the snapshot after accepting a warning.
That script executes from its canonical path, remains vulnerable to edits
between verification and execution, and warns on every run. The Blessing stores
the override, so existing Blessings must be reviewed again before they can use
canonical-path execution.

For compatibility, a script with no capabilities manifest uses Capability
Inheritance. `capabilities: { inherit: true }` makes the same behavior explicit.
Blessing records created before this mode was stored retain their previous
inheritance behavior until the user reblesses the script.
An explicit `capabilities: {}` instead establishes a memory-only empty capability
ceiling for that exact execution. It blocks automic authorization inherited from
an outer Blessed Script, Launcher policy, Direct Access Rules, and Temporary
Access Grants; a later gated request may still receive human Approval. A
snapshot-compatible script that requests no Secret Names and declares this empty
ceiling starts without Approval because doing so grants no authority. Scripts
that request Secret Names still require the ordinary Authorization Decision and
record before release, and then run beneath the empty ceiling. The ceiling uses
the same live-ancestry evidence and memory-only lifetime as active Blessed Script
state; restarting Automic Vault or losing observable ancestry ends it.

### Distribution

The app, CLI, signed helpers, signed fork Isotope releases and Isotopes tap,
website, and companion app distribute and present the system. Distribution
supports the security contexts but does not define competing domain language or
policy semantics.

The app installs its CLI through an attended administrator-authorized transaction
with protected staging and signature verification before publication. See
[ADR 0049](adr/0049-administrator-authorized-cli-installation.md).

## Authorization flow

```mermaid
flowchart LR
    U["User or automation"] --> L["Launcher"]
    L --> C["Gate Client"]
    C --> G["Authorization Gate on Mac"]
    G --> I["Verify Launcher identity and request integrity"]
    I --> P["Evaluate durable and temporary authority"]
    P -->|"policy allows"| R["Persist and verify Authorization Record"]
    P -->|"human decision required"| A["Approval on Mac or companion"]
    A -->|"allow"| R
    A -->|"deny"| D["Deny"]
    I -->|"verification fails"| D
    R --> T["Run Target or apply Secret"]
```

The Authorization Request is immutable across this flow. A cached decision may
be reused only for the same live process and complete request identity. This is
independent of whether the original Approval was carried on Mac, by iPhone, or
with Touch ID: the Authorization Decision is reused, not the human-presence or
biometric result. Reuse still requires an Authorization Record before Secret
Application. Operations that may receive long-lived AWS credentials remain
excluded and require fresh Approval.

An active Blessing is evaluated before a Temporary Access Grant. Unless an
explicit empty capability ceiling is active, a matching grant may authorize a
recognized operation beyond a narrower Blessing only inside the grant's exact
scope. Matching happens after ordinary Gate Client,
Target, request, Secret, gate, Launcher, and runtime verification succeeds.
Before presenting a queued Approval, the service checks Temporary Access Grants
again against the still-live Gate Client, current Agent Task Context, and
freshly verified Launcher and runtime posture. This permits a matching request
received before grant activation to receive its Authorization Decision under
the now-active grant without trusting stale eligibility evidence.
Each use persists its Authorization Record as policy-authorized by “Temporary
Access Grant — Write Access” before release. The controller holds a
generation-bound lease through payload loading, record persistence, retained
provenance recording, and the XPC reply, so expiry or cancellation cannot race
with an in-progress release.

After a recorded Secret Use releases or makes Secret Values available to a
Target process, the menu bar app keeps a memory-only Live Secret Use while that
process lifetime remains observable. For `av inject`, observation follows the
same PID, start time, user, and audit session across the Gate Client's `exec`
transition because Secret Values can survive `exec`; this observation is never
used as identity evidence. Varlock binds the already-live application process,
and process-based credential helpers bind their verified parent Target. The
menu shows any available Verified Launcher attribution, Target, and Secret
Names. Process liveness changes display state only: it grants no authority and
cannot revoke Secret Values already released.

The kubectl credential helper additionally binds Secret Application to the
exact kubeconfig user and normalized Kubernetes API server supplied through
Kubernetes' native `ExecCredential` request. The signed kubectl Isotope remains
unmodified; its Hardened Runtime identity establishes the Target boundary, not
operation intent. kubectl operations therefore classify as Unknown and require
Approval unless a later design introduces independently verified operation
context.

The Fastly CLI Hardener migrates only named static tokens for the official
Fastly API endpoint. Its signed Isotope stores a non-secret marker in Fastly's
config and invokes the `av` Gate Client to load, store, or forget the selected
token. The menu helper binds Secret Application to the live Developer
ID-signed, Hardened Runtime Fastly Target, its complete arguments, token name,
official endpoint, and derived Secret Name. SSO, legacy profiles, alternate
endpoints, and unknown auth fields fail closed. Fastly API operations classify
as Unknown; explicit token-reveal operations classify as a Secret Dump.

The sqlcmd Hardener migrates basic-auth passwords from the default modern
`~/.sqlcmd/sqlconfig` into Secret Custody. Its signed Isotope retains only an
`@av` marker and non-secret user, context, and endpoint metadata, and invokes
fixed Gate Client operations for password reads, stores, and deletion. The menu
helper binds Secret Application to the live Developer ID-signed, Hardened
Runtime sqlcmd Target, its complete arguments, selected user profile, endpoint,
and derived Secret Name. Custom sqlconfig paths, unsupported authentication,
unknown fields, malformed markers, and missing Secret Values fail closed. SQL
execution remains Unknown; raw config and connection-string output classify as
Secret Dumps.

Podman uses the same registry credential-helper protocol as Docker, but its
macOS remote client resolves credentials locally before sending an
`X-Registry-Auth` header to the Linux service. The Podman Hardener keeps Red
Hat's Developer ID-signed, Hardened Runtime client at `/opt/podman/bin/podman`,
selects a dedicated Automic Vault launcher as the user's global containers/image
credential helper, and replaces migrated plaintext entries with registry-only
helper markers. Docker and Podman share the registry credential Secret format,
but each remains governed by its own Authorization Gate and exact launcher.
Because the upstream remote protocol builds a header from every configured
registry credential, Podman credential reads classify as a Secret Dump.

Grants are memory-only and running countdowns use both wall-clock and monotonic
deadlines. Suspending freezes the lesser remaining duration from those clocks
and makes the grant ineligible to authorize requests. Resuming creates new
paired deadlines from that frozen remainder. An explicit extension adds ten
minutes to both running deadlines or to the frozen remainder; it cannot revive
an expired grant. An exact duplicate scope is replaced by a newly confirmed,
running ten-minute generation. The service
revokes every grant on user session inactivity, display sleep, update
installation, service stop, or app termination. Individual expiry, suspension,
resumption, and explicit End actions require no authentication.

After a successful policy decision, Automic Vault may record Retained Launcher
Provenance for signed intermediary process executions.
If ordinary ancestry later disappears, that provenance may restore the original
Launcher only at the same Authorization Gate. The complete later request is
classified against current policy and receives a new Authorization Decision and
Authorization Record.

## Identity model

The policy identity is the Launcher's designated requirement, checked against the live process and its launch chain. Paths, process identifiers, names, and icons help the user recognize software but do not establish identity. Hardened Runtime requirements and rejected entitlements form part of launcher eligibility.

An app's declared main executable may represent the app after its code signature
and exact membership in the app's resource seal are validated. A non-main
executable may represent the app only as an enabled Verified Launcher Helper
whose exact app and helper signing identities appear in the positive catalog.
The catalog contains the built-in Claude Code association and associations the
user explicitly approves after signed, sealed helpers are discovered while
adding an app as a Verified Launcher. Discovery grants no authority. The helper
review always shows Claude Code, including outside-bundle scope and opt-out.
Codex's exact sealed vendor-signed CLI is preselected for review; other discovered
helpers start unselected. Existing exact user-approved records remain valid.
The Claude exception supersedes [ADR 0061](adr/0061-user-approved-cli-helper-defaults.md)
for Claude only; Codex retains reviewed enrollment. The approval UI lists
each exact helper identity and relative path. User-approved associations bind
both, and the UI warns that enabling one makes it represent the app at every
Authorization Gate where that app has a current or future rule.
User-approved associations and disabled catalog entries are stored in the Data
Protection Keychain; absent, unreadable, or malformed stored configuration
enables no helper associations. Runtime
verification binds the live helper to the on-disk executable, validates the app
executable, and by default validates the exact helper as a required, unaltered
member of the app's resource seal.
Live helper executable verification uses fresh macOS code-signing validation
and compares the validated live CDHash with the selected file's signature
metadata, without an additional full helper-executable scan. Standalone
executables use descriptor-based signature validation bound to fresh kernel
status, CDHash, and loaded-slice evidence, avoiding parent-directory bundle
discovery. Bundle paths retain ordinary dynamic validation. PID version and
process identity must remain unchanged across discovery and parent validation;
unavailable execution-generation evidence denies helper attribution. A second
fresh validation rechecks the live identity and selected file after parent
validation. No live Security object or successful decision is cached. macOS
rejects damaged signed pages when the process accesses them; unread bytes can
fail static validation while the live process remains valid. This narrower live
integrity guarantee does not replace parent resource-seal membership, parent
executable checks, Launcher Bundle enrollment, or pre-execution Target checks.
See [ADR 0066](adr/0066-live-helper-executable-validation.md) and
[ADR 0074](adr/0074-standalone-live-signing-without-bundle-discovery.md).
When a helper also has its own nested app identity, the nested app and parent
association checks run concurrently and both finish before resolution returns.
All validation and final process-identity checks remain mandatory; no result is
reused across checkpoints. See [ADR 0069](adr/0069-parallel-nested-launcher-validation.md).

Unrelated app resources are not Launcher Identity evidence and are not scanned.
If targeted resource validation is unavailable, Automic Vault falls back to
complete bundle validation. Other bundle-contained executables do not inherit
the app identity. Launcher Bundles retain their complete enrolled-bundle and
payload verification. See [ADR 0020](adr/0020-app-launcher-main-executable.md)
and [ADR 0033](adr/0033-targeted-app-launcher-validation.md).
User-approved associations are defined by
[ADR 0034](adr/0034-user-approved-launcher-helpers.md).
A separate per-helper, Keychain-protected option permits execution outside the
parent bundle. It defaults off except for the built-in Claude Code association
and is absent from the initial helper chooser. Manually enabling the option
requires human Approval. Claude Code outside-bundle support defaults on for new
and legacy settings; a versioned configuration preserves subsequent opt-outs
and existing disabled associations. Malformed settings still disable all
associations. See [ADR 0062](adr/0062-claude-code-outside-parent-default.md). Only helpers outside the resolved parent
bundle omit relative-path and resource-seal membership checks; the live helper
must still match its on-disk code identity and exact Developer ID signing
association with eligible runtime protections. The installed parent app is
located through Launch Services and its signed main executable and exact vendor
identity are verified. Missing or invalid parent apps cannot supply authority.
Disabling the association takes precedence over this option. See
[ADR 0055](adr/0055-launcher-helpers-outside-parent-bundle.md).


Eligible Launchers must enable Hardened Runtime or be Apple platform binaries
signed as part of a macOS release, for which macOS applies the runtime
protections intrinsically. JIT executable-memory exceptions and disabled
library validation are supported compatibility exceptions. Disabled library
validation is presented as a warning because third-party code loaded into the
Launcher inherits its authority. DYLD environment-variable injection, disabled
executable-page protection, and debugger attachment remain ineligible.

New durable Launcher rules store the accepted Launcher Runtime Requirement.
Every request rechecks the live signature and permits an equal or stronger
posture, so removing an exception is safe while adding an unacknowledged
exception fails closed. Existing strict rules remain strict. Compatibility
records that predate runtime requirements retain their established behavior.

For Tool-specific Secret Gates and Execution Gates, the built-in Claude Code
association accepts disabled library validation against a strict Claude.app
rule after the complete helper association verification succeeds. Attribution
carries the verified association separately from the helper's actual runtime
posture; diagnostics and other runtime checks retain that actual posture.
This applies to existing rules without rewriting them. The exception does not
apply to Claude.app's own executable, standalone Claude Code rules, other
helpers, Direct Access Rules, or Temporary Access Grants. Missing Hardened
Runtime and blocked entitlements remain ineligible. Enrollment, helper settings,
and association Approval explain the exception and its cross-gate scope.
Disabling the association prevents new attribution through it. See
[ADR 0063](adr/0063-claude-helper-runtime-compatibility.md).

Temporary Access Grants store the live accepted Launcher Runtime Requirement
and require an exact posture match on every use. This intentionally rejects a
runtime posture change in either direction during the short grant instead of
silently changing its scope.

Retained Launcher Provenance identifies an intermediary by its macOS process
execution identity, including PID version and process start time, and by its live
code identity. PID alone, PID plus start time, a pathname, or a basename is not
sufficient: `exec` preserves PID and start time while changing the executable
generation. Retained records are memory-only, are revalidated before use, and
expire when the process execution or menu bar helper exits.

The Gate Client and Target remain separate roles. A signed client submits the request. The Target performs the operation and may receive the Secret. Conflating them hides confused-deputy and target-substitution risks.

Every Approval presents the available live process path between the Target and
Verified Launcher. Each process reports whether its live code signature
is valid and whether its Hardened Runtime posture meets the same baseline used
for Launcher eligibility. The Gate Client is identified separately because it
may transport a request without being the Target or an ancestor of the Target.
An interpreter that executes mutable source is called out even when its own
executable is signed and hardened: executable posture does not authenticate the
application source, dependencies, plug-ins, or native extensions that can
observe a Secret after Application. These findings inform Approval; they do not
create authority, replace Target verification, or imply that a Target will keep
a Secret confidential.

Execution Chain labels may identify an invocation such as `npm` from mutable
process arguments. They retain the interpreter's executable path and runtime
posture and do not establish the invoked code's identity. Known script interpreters
may show their first argument as an unverified script operand; option-led
invocations are omitted, and script arguments are not displayed. SSH Approvals identify
the local SSH client separately from the `av` signing Target and describe the
operation as authentication, which may permit remote writes.

The horizontal Execution Chain also includes the selected Verified Launcher and
its available observed ancestors, oldest first. Ancestors above that Launcher
are diagnostic context only: they neither supply authority nor become Target
candidates. Collection remains bounded and stops when process information is
unavailable; it does not claim to reconstruct missing historical ancestry.

For `av proxy`, the CLI remains the Gate Client and the signed proxy helper is
the immediate Secret Target. The launched executable is bound as the Proxy
Session Target and receives bearer Secret References. Its PID version, start
time, and available live code identity constrain session lifetime. They do not prove the
origin of an individual loopback TCP connection.

## Policy model

Each Authorization Gate owns one Authorization Policy:

1. The gate defines an explicit default Access Level.
2. Launcher-specific rules override that default for matching Verified Launchers.
3. An unverifiable Launcher receives no durable policy grant.
4. The classifier describes the operation's characteristics.
5. Policy must permit every characteristic for automic authorization.
6. Unknown prevents automic authorization.

Access Levels are named presets over operation characteristics. The user sees a small set of presets and concrete Approval reasons. The policy engine's target model keeps Homebrew Update, Local Write, System Write, Remote Write, Elevated Secret Application, Unconstrained Secret Application, and Secret Disclosure distinct.

Direct Access is available only at the Direct Secret Gate. It permits
Unconstrained Secret Application for exact Secret Names in the matching
Launcher’s Direct Access Rules. It does not turn unknown Tool operations into
recognized operations and does not apply to Tool-specific Gate Clients.

### Descendant Launcher rule overrides

Launcher rules default to nearest explicit rule precedence. A per-rule
`overridesDescendantRules` choice, absent or false for existing records, lets an
ancestor take precedence only with verified live original-parent execution
links to the nearer Launcher. The outermost eligible override wins; aliases of
the same process do not override each other. Denial-only rows do not supply an
explicit Access Level or an override. Retained provenance alone cannot prove
this relationship. Runtime requirements on overridden explicit rules still
apply, and all matching explicit Denial Thresholds remain vetoes.

Both enabling and disabling require human Approval and compare the reviewed
rule against current protected storage before saving. Other policy edits retain
the choice. Authorization History records when an override permits an operation
that a descendant's explicit rule would have sent to Approval. See
[ADR 0065](adr/0065-descendant-launcher-rule-overrides.md).

### Denial precedence

Default and Launcher-specific Denial Thresholds are stored alongside allow presets in the
Data Protection Keychain. An absent threshold preserves existing behavior.
An unreadable policy store denies gated requests rather than bypassing a possible
denial through manual Approval. Thresholds use each gate's supported preset
order, including its existing compatibility classifications; they do not create
a universal ranking of operation characteristics. Unknown only is a denial-only threshold (`unknownOnly`) for unclassified operations. Existing thresholds still include Unknown. Narrowing a broader denial to Unknown only requires Approval; the allow boundary cannot include Unknown.

The default Denial Threshold applies only when no Launcher-specific record
matches any attributed Launcher requirement. SSH retains a narrower boundary:
only records for the nearest Verified Launcher suppress its default Denial
Threshold. An upper ancestor's override cannot suppress that default Deny; all
attributed ancestors still participate in explicit denial vetoes.
All matching explicit denials are
checked first; one matching rule cannot bypass another matching denial. With no
matching rule, missing or unverifiable attribution does not bypass the default
denial. Default automic authorization requires an eligible Launcher runtime;
default denial does not. The UI labels these settings Default Policy and scopes
its Hardened Runtime requirement to auto-allow. A denial-only row inherits the
default allow level but owns its denial.
Adding a rule that weakens fallback denial requires Approval and compares the
approved fallback threshold under the policy lock. Default allow edits preserve
default denial. See [ADR 0056](adr/0056-default-denial-threshold.md).

Denial is checked before Blessings, policy, Temporary Access Grants, decision
reuse, and human Approval, and checked again for queued requests and before
Secret release. Temporary Launcher Denials override authority only for their
exact Launcher requirement, gate ID, and operation threshold for two elapsed
minutes. Two Approval presentations for the same eligible Launcher at that gate
within thirty seconds offer the Deny disclosure; cancellation never activates it.
Menu-bar cancellation removes only the selected temporary rule. Expiry and
cancellation restore ordinary policy, including persistent denial.
History records automatic denials and their source without generating another
Approval notification. See [ADR 0053](adr/0053-launcher-denial.md) and
[ADR 0054](adr/0054-scoped-temporary-denial.md).

### Current compatibility model

The shipped policy store encodes one legacy classification per request and persists legacy access-level raw values in Keychain. The product retains those raw values while mapping them to canonical Access Levels:

- `noAccess` becomes Approval Required.
- `readOnly` becomes Read Only, except at the Homebrew Execution Gate where it becomes Read & Update.
- Homebrew's `readOnlyAndUpdates` becomes Read & Update.
- `readOnlyAndLocalWrites` becomes Local Write.
- `fullExceptSecretDumps` becomes Write Access.
- `fullIncludingSecretDumps` remains the stored Full Access preset. Authorization Gate controls display Secret Disclosure, or Elevated Secret Application for AWS. Execution Gates retain Full Access; signing and authentication gates retain their specialized labels. These display names do not change grants, classification, Denial Threshold ordering, or Blessed Script syntax.

At the GPG Signing Gate, persisted values that permit Local Write normalize to
Allow Signing; all others normalize to Approval Required. This preserves each
stored rule's effective signing authority while omitting policy presets that
cannot describe a distinct GPG operation.

The Homebrew migration intentionally broadens persisted `readOnly` rules to allow explicit `brew update`. Homebrew could already update itself and its package metadata as a secondary effect of an authorized inspection command, so the old distinction did not enforce strict read-only execution. The legacy `update` classification covers only `brew update`, a Homebrew Update. The legacy `secretDump` classification covers both Secret Disclosure and AWS Elevated Secret Application. The legacy `mutating` classification can cover local, system, or remote effects. Replacing those values with characteristic sets is a policy-engine migration. It requires a reviewed Tool catalog, compatibility tests, and proof that no existing rule gains authority. Until that migration, the legacy classifier remains the enforcement source and the UI explains its established behavior with the canonical names.

## File descriptor delivery

`av inject --mode=fd +FOO:3 +BAR:4 -- COMMAND` performs Secret Application through
one anonymous pipe per Secret. The signed `av` Gate Client submits the distinct
`inject-fd` operation, which older helpers reject. The app validates the complete
mapping and constructs canonical mapping detail for the immutable request,
iPhone Approval digest, and persisted Authorization Record. Every invocation
requires fresh Approval, without Direct Access, Blessing, Tool-specific policy,
or temporary-grant authorization. The ordinary record-before-release transaction
and exact Project Value selection still apply.

Only unoccupied descriptors of 3 or higher are accepted. The CLI reserves them
with close-on-exec before XPC, receives length-delimited UTF-8 Secret bytes,
prebuffers every pipe using nonblocking writes, and closes every write end before
executing the Target with the same PID. Failure to buffer a complete Value denies
execution and closes all pipes. Only the requested read ends have close-on-exec
cleared for the Target. The requested names are removed from its environment.
FD mode does not support shebang dispatch, missing Secrets, or environment
replacement flags. Pipe capacity bounds each Value; this is not a streaming
export or backup format. See [ADR 0043](adr/0043-file-descriptor-secret-delivery.md).

## Secret custody and availability

Secret bytes stay in the app's private Keychain access group. Gate policy stays
in a separate Keychain service. Authorization History records are authenticated
and encrypted in Application Support with a key held in a separate Data
Protection Keychain service. Availability controls whether Keychain may return
a Secret while the device is locked. Authorization controls whether the
operation may receive it. Both checks must pass.

For each requested Secret Name, the menu bar app selects a Value from the
Authorization Request's working directory. It examines that physical canonical
directory and each physical parent on the same filesystem. The nearest Project
Value wins; otherwise the Global Value is used. If neither exists, the Secret is
missing. Selection does not inspect `.git`, Git configuration, environment
variables, or repository metadata, and it does not cross a filesystem boundary.

The app resolves every selected Value before authorization, binds the exact
sources into the immutable Authorization Request and Authorization Record, and
loads those exact Keychain items only after authorization succeeds. Failure to
read a selected Value denies the request; it never falls back to an ancestor or
Global Value.

A Project Directory path is selection context supplied by the Gate Client, not
an authority boundary or software identity. Name-based policy, including Direct
Access Rules and Blessings, applies to all Values of that exact Secret Name. A
Launcher with authority for a Secret may choose a working directory and thereby
choose among its Values.

Secret management requires When Unlocked Keychain access and complete inventory,
including when all Secrets allow locked use. See
[ADR 0087](adr/0087-secret-management-availability.md).

Availability, synchronization, and renaming apply to every Value of a Secret. Multi-item
mutations persist a forward-repair journal before changing Value items. The app
resumes an interrupted operation, and affected Secret Names remain unavailable
until repair completes. Removing one Value retains name-based policy while
another Value remains; removing the last Value deletes the Secret and revokes
its Direct Access Rules.

A Gate Client's code signature authenticates the component but grants no
authority to retrieve an existing Secret. The approval service exposes no
generic Secret-load operation. Existing Secret bytes may leave custody only as
the payload of a complete Secret Application or Secret Disclosure after its
Authorization Decision and verified Authorization Record. Checks used while
storing or migrating Secrets compare and verify values inside the menu bar app
and return status only.

Direct Access Rules are authorization policy, not Secret Availability. They are
stored separately from Secret bytes. Removing one Value does not revoke rules
while the Secret retains another Value. Renaming a Secret or deleting its last
Value revokes its rules so recreating an old Secret Name cannot silently restore
authority.

Human Approval requires an active user session and awake displays. Requests that still need a human decision are denied if the session becomes inactive or the displays sleep. Policy-authorized requests may proceed while locked only when every requested Secret has Available While Locked enabled.

iPhone Approval changes the human-presence surface, not the Local Execution
Boundary. While enabled and backed by at least one registered iPhone, a pending
request may remain eligible for Approval while the Mac session is inactive or
its displays sleep. The originating process must remain alive, and the Mac must
still validate the exact response and persist and verify its Authorization
Record before allowing the operation. AWS MFA entry remains Mac-local and keeps
the active-session and awake-display requirement.

Touch ID Approval remains Mac-local and therefore keeps the active-session and
awake-display requirements. Each allow action evaluates biometric-only Local
Authentication with no reuse interval or credential and companion fallback.
The result applies only to the exact Approval panel or authority change that
requested it.

## iPhone Approval

The companion app supports iPhone (including iPhone Duo) and iPad. References
below to a phone include either supported device. iPad uses the same account
root key, registration, subscription, and per-device biometric checks. Neither
window size nor input method supplies authority. Mac execution of the companion
app, Mac Catalyst, and visionOS distribution remain disabled. See
[ADR 0071](adr/0071-ipad-approval.md).

iPhone Approval uses a product-specific 256-bit account root key generated on
an Apple device and stored as a synchronizable iCloud Keychain item. It does not
reuse another product's key. Possession of this key makes every eligible iPhone
on that iCloud Keychain account an Approval carrier for every enrolled Mac.
There is no per-device pairing or revocation in the initial design.

The root key derives independent keys and opaque identifiers for relay routing,
relay authorization, Authorization Requests, responses, cancellations, and
device registration. Request and response envelopes are authenticated and
encrypted before reaching the relay. Responses bind the request identifier and
digest of the complete immutable request. The first valid response accepted by
the Mac wins; stale, modified, replayed, or mismatched responses are rejected.

Eligible requests may offer a Temporary Launcher Denial in the full iPhone app.
The offer uses a reserved `Temporary Launcher Denial` detail section with `Action`
and `Scope` rows, preserving the complete request digest on older phones. These
rows describe an action, never supply enforcement identity or policy. The Mac
accepts the response only for an offered, still-active request and applies its
retained Verified Launcher, gate, and operation threshold for two continuous
minutes. Denial requires neither a subscription nor biometric authentication.
Early cancellation remains in the Mac menu bar. See [ADR 0057](adr/0057-iphone-temporary-denial.md).

The relay may observe opaque routing identifiers, ciphertext size, timing,
delivery status, and APNs device tokens required for delivery. It cannot read or
forge Authorization Requests or responses. It stores no request history. It
durably retains only opaque revoked room identifiers so emergency recovery
continues to invalidate old keys after a relay restart.
Pending requests remain authoritative on their Macs and are republished after a
relay reconnect. A relay restart may delay an Approval and may lose an
unacknowledged response; either case fails closed.

An iPhone registers only after proving possession of the account root key and
obtaining notification authorization and an APNs token. A Mac may enable iPhone
Approval only after observing a recent eligible registration. Once enabled,
APNs delivery is a wake-up mechanism rather than proof that a notification was
shown. The phone is the sole allow surface until the feature is deliberately
disabled or recovered.

Notification Approvals bind the same exact request as the full app. Requests
with Unknown operation risk, Secret Disclosure, Unconstrained Secret
Application, or a security warning require review in the full iPhone app.
Notification content is redacted on the lock screen and never includes Secret
values. The iPhone does not persist Authorization History. It may keep at most
50 protected, device-local Request History entries for responses successfully
sent from that phone and pending requests whose cancellation the iPhone
received from the Mac. Cancellations carry the same encrypted, redacted request
summary in a silent background notification so the app can record them without
alerting the user. iOS may delay, throttle, or discard background delivery, so
Request History is a convenience and is not guaranteed complete. These
summaries omit Secret Names, working directories, and
expanded request details, are excluded from backup, and do not claim that the
Mac accepted a response, allowed an operation, or why it canceled a request.

Before signing and transmitting any allow response, the iPhone app verifies a
current iPhone Approval subscription from StoreKit's signed transaction ledger.
Missing, expired, revoked, or unverified entitlement state fails closed. Denial
does not require a subscription. Subscription state is not sent to the relay or
Mac and does not participate in Authorization Policy; a subscription never
authorizes a request or weakens the Mac's response validation and recording
requirements.

Biometric protection is optional and configured independently on each iPhone.
When enabled, an Approval requires Face ID or Touch ID on that physical iPhone,
without passcode or companion-Mac fallback; Apple Watch Approval is then
unavailable. When disabled, actionable notifications may also appear on Apple
Watch. Deny is the first non-destructive notification action so Apple Watch
Double Tap cannot approve.

iPhone Mirroring and forwarding iPhone notifications to a Mac can weaken the
intended physical separation when biometrics are disabled. Setup warns the user
and points to Apple's per-app Show on Mac and Mirroring controls. The product
does not claim a physical-phone boundary unless biometric protection is enabled
on every eligible iPhone.

Emergency recovery requires macOS system authentication, disables iPhone
Approval, cancels pending requests, rotates the account root key, and
invalidates all prior phone registrations across the account. Re-enrollment is
account-wide. Ordinary disable and re-enable does not rotate the key.

## Touch ID Approval

Touch ID Approval is a separately enabled Mac-local human-presence surface. Its
choice is stored in the app's Data Protection Keychain so same-user software
cannot add the surface by editing preferences. Enrollment first uses the current
human Approval surface to authorize the broader authority model, then requires
Touch ID on that Mac. Disabling it removes authority and is immediate.

Every use creates a new Local Authentication context, disables biometric result
reuse, and requests biometrics only. A password, passcode, Apple Watch, or
pointer-driven allow action cannot satisfy it. When iPhone Approval is also
enabled, either a valid phone response or a successful Touch ID evaluation may
carry the Approval; the first result wins and the other pending transport is
canceled. Relay state never toggles this choice. Memory-only reuse of the exact
Authorization Decision under the ordinary live-process and complete-request
constraints does not reuse the Local Authentication result.

The Approval window embeds Apple's `LAAuthenticationView` by default when Touch
ID Approval is enabled. It begins a fresh biometric-only evaluation once the
window is displayed, bound to Approve Once. The native indicator sits inside a
non-interactive approval status pill with no click or keyboard action. Broader
actions remain in a separate menu; selecting one cancels the embedded attempt
before starting a separate evaluation for the selected scope. Dismissal
invalidates the context; canceled, replaced, and duplicate callbacks cannot
approve. The Keychain-protected presentation setting restores
the click-then-system-prompt flow when disabled. Missing settings default on;
unreadable or malformed settings fall back to the click-first flow. See
[ADR 0051](adr/0051-embedded-touch-id-approval.md).

## Recording before release

An allowed Secret Use must produce a persisted, verified Authorization Record before the secret bytes leave custody. A failure to write or read back the record denies release. Denial and internal-failure records are best effort because recording failure must not replace the original denial with authority.

No trusted-client shortcut may bypass this ordering. A signed Gate Client may
submit an Authorization Request or an approved Secret mutation; it may not ask
the menu bar app to return an arbitrary existing Secret for client-side
inspection or migration.

Authorization History is bounded local operational history. Same-user compromise or storage failure can damage it. Product copy must not promise an append-only audit trail or complete forensic evidence.

Each allowed Secret Use synchronously encrypts, commits, reads back, and verifies
only its new Authorization Record before release. Historical rows are authenticated
on disclosure and maintenance, not as a prerequisite for unrelated Secret Use.
Encryption and Keychain custody are unchanged.

The 1–1024 MiB setting (default 25 MiB) is an encrypted payload retention target,
not an instantaneous cap or maximum SQLite file size. Maintenance runs hourly
while active, after startup/wake when overdue, and earlier under estimated size
pressure (with a one-minute retry interval). Reads always filter records outside
the 30-day window. Maintenance authenticates a bounded sequence of rows outside
the insertion lock, then rechecks each selected row and deletes it in a short
transaction. Concurrent inserts are excluded from that pass. Maintenance failure
is logged, preserves unchecked rows, and does not invalidate a separately verified
new record. See [ADR 0067](adr/0067-periodic-history-maintenance.md), which revises
[ADR 0047](adr/0047-encrypted-rolling-authorization-history.md) and
[ADR 0050](adr/0050-configurable-authorization-history-size.md).

Dashboard refreshes combine the first History page, retained-day count, and
24-hour activity in one authenticated scan. Ciphertext is copied in bounded
batches and decrypted outside the insertion lock. Commit notifications reuse a
display snapshot for up to one minute and authenticate only newly appended rows;
explicit refreshes rescan. Maintenance, imports, and SQLite commits from other
connections invalidate that snapshot. CLI disclosure retains its existing
verified snapshot path. See [ADR 0068](adr/0068-dashboard-history-reads.md).

For an automically authorized Secret Use, the Authorization Record includes the
Target's available Hardened Runtime posture at authorization time. Ordinary
`av inject` requests inspect the resolved Target executable because it has not
started yet; integrations with an existing Target process inspect that live
process. Missing or unsafe posture is recorded as exposure information without
changing the Authorization Decision.

The exact Agent Task Context UUID is not part of the Authorization Record or
telemetry. History identifies the Temporary Access Grant decision source,
Verified Launcher, Authorization Gate, and operation without persisting the
forgeable task label.

## Mediation limits

Wrappers and PATH stubs mediate the command path they occupy. They do not intercept every `exec`. A process can invoke an underlying executable by absolute path. Vault-managed Secrets should remain unavailable to that direct process, but ambient credential providers may still authorize it. Doctor can report resolution and integrity problems; it cannot turn PATH mediation into system-wide execution containment.

After Secret Application, the Target controls its own memory, plugins, helpers, child processes, and output. Authorization limits which Target receives a Secret. It does not prove that Target will keep it confidential.

The Secret Proxy adds a narrower but still bearer-based boundary. The launched
Target does not receive raw Secret bytes from Automic Vault, but it controls its
Secret References, Proxy Credential, requests, dependencies, children, and
responses. Same-user code that can inspect or modify an unhardened Target may
use those bearer values. Even with per-flow PID attribution, injected code would
act from the approved process. The UI therefore reports Target Hardened Runtime
posture without making it a condition for manual Approval.

The proxy helper is separately signed, enables Hardened Runtime without
exceptions, has no Keychain authority, and receives only the Secrets needed for
one authorized request. Network parsing is outside the Keychain-owning app.

## Secure defaults

New Secret Gates start at Read Only. The GPG Signing Gate starts at Approval
Required and exposes Allow Signing as its only automic level. The Homebrew
Execution Gate starts at Read & Update, which adds `brew update` without
authorizing installation, upgrade, reinstall, removal, or other writes. Unknown
operations and unverifiable Launchers require a human decision or denial
according to the failed check. Every default and Launcher-specific rule is
explicit and persisted.

The Direct Secret Gate starts at Approval Required and has no broad default.
Adding each Direct Access Rule requires an explicit warning and acknowledgement.
Runtime signature or Hardened Runtime verification failure disables automic
authorization and falls back to Approval when human approval is available.
An eligible Launcher that disables library validation remains subject to its
exact designated requirement and live runtime check, and the UI warns that
loaded third-party code can inherit its authority.

A failed Launcher Bundle integrity or enrollment check is stricter: it denies
the request and cannot fall through to Approval or ordinary signed-app
eligibility. This prevents a changed or copied generated bundle from retaining
authority by being re-signed.

Detached-process access is off by default. While it is off, Retained Launcher
Provenance may be observed in memory only to explain an Approval that the setting
would have avoided; shadow records cannot authorize. Enabling the setting
extends a verified Launcher's gate-specific attribution through a live signed
descendant after its original parent chain exits. The UI must explain that this
widens the lifetime of authority and that a Launcher Bundle can bring a
recurring mutable or injectable harness up to Verified Launcher requirements.
An enrolled Launcher Bundle payload representing its own bundle is not Retained
Launcher Provenance and does not require this setting.

While any Temporary Access Grant exists, a non-activating strip shows directly
below the menu-bar item with every scoped grant, second-accurate remaining active
time, suspension state, successful-use count, last-use time, and Add 10 Minutes,
End, and countdown-toggle actions. The menu mirrors these actions and the shield
turns orange. Automatic-request notifications stack below the strip.

An off-by-default setting may collapse the strip after five seconds into a
visible warning tab at the nearest horizontal screen edge. Selecting that tab,
or the matching menu action, restores the complete strip and restarts the delay.
A newly created grant always restores the complete strip.
Clicking the strip outside its controls can also collapse the current strip
immediately without changing the global auto-collapse setting.
The orange menu-bar
shield, active-grant menu entries, and immediate End action remain continuously
available. This continuous indication is part of the temporary escalation's
safety model, not a source of authority. See [ADR 0041](adr/0041-collapsible-temporary-access-grant-strip.md).

## CLI settings

`av settings` reads and changes a closed catalog through the signed Gate Client
and running app. Compact notifications remain directly writable. Feedback and
persistent grant-strip auto-collapse live in the Data Protection Keychain and
require Approval for changes from either CLI or Settings. Both paths compare
the reviewed value and verify an Authorization Record before saving. Legacy
visibility defaults are ignored; upgrades restore visible defaults. Policy and
Approval-method settings are outside this API.

The catalog also includes `default-secret-availability`, protected by the same
Approval, compare-before-write, and recording path. Missing settings select
`when-unlocked`; malformed or unreadable settings deny implicit creation. New
Secrets inherit it unless creation explicitly selects availability. Existing
Secrets retain their availability. The Add Secret form starts with this default
and falls back to When Unlocked if the setting cannot be read.
`av save --available-while-locked` uses a distinct XPC operation that older apps
reject. Its save Approval names the all-Value availability change. The app uses
the existing forward-repair journal before writing the supplied Value; a later
Value-write failure does not roll back an approved availability change.
See [ADR 0083](adr/0083-default-secret-availability.md) and
[ADR 0076](adr/0076-cli-presentation-settings.md).

## Source of truth

This repository owns the domain language, architecture, and ADRs. Endorsed properties should adopt these terms and link here. Experimental integrations stay outside the canonical model until the project endorses them.
