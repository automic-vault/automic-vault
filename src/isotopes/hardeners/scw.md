# Scaleway CLI

Run `av harden scw` to download and verify the pinned Apple Silicon scw 2.69.0 release. Homebrew is optional. The Hardener imports one flat default configuration into SCW_CREDENTIALS and removes the secret_key after storage succeeds. Without a config, the launcher installs but protected commands require SCW_CREDENTIALS. Rerun hardening to import a flat config later. Named profiles, alternative endpoints, symlinked config paths and commented credentials are unsupported. The Hardener drops the SDK’s example profile key. Run `av scan` to check for other plaintext copies.

The launcher supports `scw instance server list`, `get UUID` and `delete UUID`, optionally followed by `zone=fr-par-1` or another supported zone. Deleting a server can also delete its volumes. Use explicit zones when managing resources. Other operations are blocked except help and version. Use /usr/local/bin/scw and check command lookup after installation.
