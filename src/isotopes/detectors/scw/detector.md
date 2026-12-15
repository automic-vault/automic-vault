# Scaleway CLI

The [Scaleway configuration file](https://www.scaleway.com/en/docs/scaleway-cli/reference-content/scaleway-configuration-file/)
can store a reusable API secret key. Software running as you can read it.

## What we check

Scan checks for a nonempty `secret_key` at the top level or inside a profile.
An `access_key` alone identifies the key. Scan checks all of these locations
even when another file is active.

- `$SCW_CONFIG_PATH`
- `$XDG_CONFIG_HOME/scw/config.yaml`
- `~/.config/scw/config.yaml`

Detection covers the CLI's line-based YAML mappings in the first MiB of each
readable file. It does not parse arbitrary YAML or resolve aliases.

## Mitigation

Rotate exposed API keys, verify replacement access, and remove the old keys
from every affected profile and backup. This Detector reports exposure only.
There is no Scaleway Hardener.
