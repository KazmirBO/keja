#!/usr/bin/env bash
# Builds the installation package: the RDP process as a Tauri sidecar (named with the target triple),
# the frontend and the installers.
# Usage: scripts/build-release.sh [arguments for `tauri build`, e.g. --bundles deb]
# The variable PROFILE=debug speeds up a trial build (release by default).
set -euo pipefail
cd "$(dirname "$0")/.."

profile="${PROFILE:-release}"
triple="$(rustc -vV | sed -n 's/^host: //p')"
ext=""
case "$triple" in *windows*) ext=".exe" ;; esac

if [ "$profile" = "release" ]; then
  cargo build --locked --release --manifest-path tools/rdp/Cargo.toml -p rdp-worker
else
  cargo build --locked --manifest-path tools/rdp/Cargo.toml -p rdp-worker
fi

mkdir -p crates/app/binaries
cp "tools/rdp/target/$profile/rdp-worker$ext" "crates/app/binaries/keja-rdp-worker-$triple$ext"

# `tauri build` does not take --locked directly; this check ends the build with an error when
# Cargo.lock does not match Cargo.toml (cargo will not silently change dependency versions then).
cargo metadata --locked --format-version 1 > /dev/null

pnpm --dir app/ui install --frozen-lockfile
pnpm --dir app/ui build
cd crates/app
../../app/ui/node_modules/.bin/tauri build "$@"
