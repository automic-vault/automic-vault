#!/bin/sh
# --- irnbru
# secrets:
#   - keyring/apple-notarization/mxcl@me.com
# ---
set -eu

APPLE_USERNAME=${APPLE_USERNAME:-mxcl@me.com}
: "${APPLE_TEAM_ID:?error: APPLE_TEAM_ID is required}"

if [ -z "${APPLE_PASSWORD:-}" ]; then
  APPLE_PASSWORD=$(/opt/bru/bin/keyring get apple-notarization "$APPLE_USERNAME")
fi

output="$(/usr/bin/xcrun notarytool submit \
  --apple-id "${APPLE_USERNAME}" \
  --team-id "${APPLE_TEAM_ID}" \
  --password "${APPLE_PASSWORD}" \
  --wait \
  "$1" \
  2>&1)"
printf '%s\n' "$output" >&2
printf '%s\n' "$output" | grep -q "status: Accepted"
/usr/bin/xcrun stapler staple "$1" >&2
/usr/bin/xcrun stapler validate "$1" >&2
