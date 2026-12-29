#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
arch="${1:-$(uname -m)}"
args=()
out=src-tauri/target
if [[ "$arch" != "$(uname -m)" ]]; then
  target="$arch-apple-darwin"
  [[ "$arch" == arm64 ]] && target=aarch64-apple-darwin
  out="$out/$target"
  args+=(--target "$target")
fi
npm run tauri -- build --bundles app ${args[@]+"${args[@]}"}
app="$out/release/bundle/macos/Nodavo.app"
if [[ -z "${APPLE_SIGNING_IDENTITY:-}" ]]; then
  codesign --force --deep --sign - "$app"
fi
codesign --verify --deep --strict "$app"
if [[ "$arch" == "$(uname -m)" ]]; then
  python3 scripts/smoke.py "$app/Contents/MacOS/nodavo"
fi
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
ditto "$app" "$stage/Nodavo.app"
ln -s /Applications "$stage/Applications"
dmg="dist/Nodavo-macOS-$arch.dmg"
hdiutil create -quiet -ov -volname Nodavo -format UDZO -srcfolder "$stage" "$dmg"
hdiutil verify -quiet "$dmg"
ls -lh "$dmg"
