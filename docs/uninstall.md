# Uninstall Automic Vault on macOS

If you only installed the app and never set up credentials or hardened a Tool,
skip to [Remove the app and CLI](#remove-the-app-and-cli).

## Keep access to your accounts

1. Pause automation that uses Automic Vault. While the app is still installed,
   run `av list` for Secret Names and `av doctor` for installed protections.
   Check your scripts, shell startup files and Tool settings too. Doctor
   cannot find every reference to `av`.
2. Arrange replacement access first. For example, register a replacement SSH
   key with each host and test it in a separate session before revoking the
   previous key. Keep a working session open until you verify the replacement.
   If your only copy of a credential is in the vault, stop until you have
   another way in.
3. Decide separately whether to delete stored Secrets. Removing the app
   leaves Keychain items behind. Deleting a synchronized Secret can also
   delete it on other devices. Neither action revokes a credential at its
   provider. Revoke retired credentials there once the replacements work.

## Undo the integrations you used

- **SSH.** Review the settings below the Automic Vault block in
  `~/.ssh/config` first. Removing the block can reactivate other keys or
  agent forwarding. In **Settings → SSH Agent**, choose **Remove OpenSSH
  Configuration**. Check the replacement connection before disabling the agent.
- **Git.** Review any changes to `gpg.program`, `gpg.format` and
  `commit.gpgSign`. Restore your signing configuration and verify a signed
  commit. For old HTTPS installations, follow the
  [Git routing removal steps](../src/isotopes/hardeners/gh_cli.md#git-https-transport-deprecated)
  to avoid silently reactivating an old credential helper.
- **Homebrew.** If you hardened Homebrew itself, run `av unharden brew`
  and follow the displayed administrator step while the CLI is still installed.
  This returns the prefix to user control. Stop using hardened Tools from that
  prefix before changing ownership. Hardening may have changed shell startup
  files such as `~/.zprofile` to use `/usr/local/bin/brew`. Unhardening
  removes that launcher. Restore only the references it changed to
  `/opt/homebrew/bin/brew`, including any `brew shellenv` invocation.
  Open a new shell and verify `command -v brew` before proceeding.
  Installing the app by cask alone does not require this step.
- **Other Tools.** Review the [Hardener instructions](../src/isotopes/hardeners/)
  for each Tool you configured. Replace credential helper references such as
  AWS `credential_process` and Docker credential helpers with your new setup.
  Check scripts for `av inject` and `av proxy`. Restore the upstream Tool
  before removing its launcher. For an Isotope installed by Homebrew, check
  `brew list --formula --full-name` and uninstall only the formula you intend
  to replace. Untap `automic-vault/isotopes` only after removing its last
  formula and cask.
- **Launchers.** Use `type -a` with each command name to locate wrappers.
  Inspect each file before moving it aside. A script starting with
  `#!/usr/local/bin/av` depends on the CLI and could be your own Blessed
  Script. Keep your scripts. Never delete a file based on its name alone.
  Open a new shell and verify the intended command resolves and works.

## Remove the app and CLI

Quit Automic Vault from the menu bar. If installed by Homebrew, run
`brew uninstall --cask automic-vault`. The cask also removes the Launch Agent.

For a manual installation, unload the Launch Agent in your own login session
if it is still loaded, then move its file and the app to the Trash in Finder.

```sh
launchctl bootout "gui/$(id -u)/com.automicvault.menubar-helper"
```

- `~/Library/LaunchAgents/com.automicvault.menubar-helper.plist`
- `/Applications/Automic Vault.app`

For either installation, check `type -a av`. If you installed the standalone
CLI, confirm that `/usr/local/bin/av` is your Automic Vault executable before
removing that file with administrator privileges. Leave unrelated files
alone. Open a new shell and check `type -a av` again.
