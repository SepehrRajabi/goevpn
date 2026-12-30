#!/bin/bash
# Packs dist/GoeVPN.app into dist/GoeVPN.dmg. build.sh does this by itself.
set -euo pipefail
cd "$(dirname "$0")/.."
stage=$(mktemp -d)
chmod 755 "$stage" # becomes the root folder of the disk image
trap 'rm -rf "$stage"' EXIT
ditto dist/GoeVPN.app "$stage/GoeVPN.app"
ln -s /Applications "$stage/Applications"
cp app/first-steps.txt "$stage/First Steps.txt"
rm -f dist/GoeVPN.dmg
hdiutil create -quiet -volname GoeVPN -srcfolder "$stage" -fs HFS+ -format UDZO dist/GoeVPN.dmg
hdiutil verify -quiet dist/GoeVPN.dmg
echo "Built dist/GoeVPN.dmg"
