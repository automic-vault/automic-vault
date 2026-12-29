#!/bin/bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
package="$repo/src/menu-helper"
signed=0

if [[ "${1:-}" == "--signed" ]]; then
  signed=1
  shift
fi

if [[ $# -gt 1 ]]; then
  echo "usage: $0 [--signed] [menubar-executable]" >&2
  exit 64
fi

if [[ $# -eq 1 ]]; then
  menubar=$1
else
  swift build \
    --package-path "$package" \
    --configuration debug \
    --product AutomicVaultMenubar \
    --disable-automatic-resolution
  bin_dir=$(swift build \
    --package-path "$package" \
    --configuration debug \
    --show-bin-path)
  menubar="$bin_dir/AutomicVaultMenubar"
fi

if [[ ! -x "$menubar" ]]; then
  echo "error: menu helper is not executable: $menubar" >&2
  exit 1
fi

bundle_id=$(plutil -extract CFBundleIdentifier raw "$package/Info.plist")
agent_bundle_id=$(plutil -extract AssociatedBundleIdentifiers raw "$package/LaunchAgent.plist")
if [[ "$agent_bundle_id" != "$bundle_id" ]]; then
  echo "error: Login Items must associate the launch agent with $bundle_id" >&2
  exit 1
fi

python3 "$repo/scripts/test-cli-install-refresh.py"
python3 "$repo/scripts/test-cli-installer.py"
python3 "$repo/scripts/test-overview-hover.py"
localization_args=("$menubar")
if [[ "$signed" -eq 1 ]]; then
  localization_args=(--signed "$menubar")
fi
python3 "$repo/scripts/test-localization.py" "${localization_args[@]}"

checks=(
  --self-check-approvals
  --self-check-approval-callsite
  --self-check-approval-process-execution
  --self-check-standalone-launchers
  --self-check-secret-mutations
  --self-check-metadata-disclosure
  --self-check-gh-read-only
  --self-check-docker-credentials
  --self-check-terraform-credentials
  --self-check-aliyun-credentials
  --self-check-wakatime-credentials
  --self-check-kubectl-credentials
  --self-check-sqlcmd-credentials
  --self-check-oxide-credentials
  --self-check-goat-credentials
  --self-check-railway-credentials
  --self-check-ordercli-credentials
  --self-check-openhue-credentials
  --self-check-plumber-credentials
  --self-check-uaa-credentials
  --self-check-aws-read-only
  --self-check-brew-read-only
  --self-check-transient-approvals
  --self-check-retained-provenance
  --self-check-dashboard-refresh
  --self-check-dashboard-search
  --self-check-update-toolbar
  --self-check-launch-agent-handoff
  --self-check-menu-status
  --self-check-grant-panel-layout
  --self-check-scan-scheduling
  --self-check-text-paste
)

if [[ "$signed" -eq 1 ]]; then
  checks+=(--self-check-keychain-persistence)
fi

for check in "${checks[@]}"; do
  "$menubar" "$check"
done

echo "menu helper self-checks passed (${#checks[@]})"
