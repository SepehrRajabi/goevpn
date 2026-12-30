#!/bin/bash
# Builds dist/GoeVPN.app, .zip and .dmg for Intel and Apple Silicon,
# macOS 12 and later. Needs Go and the Xcode command line tools.
set -euo pipefail
cd "$(dirname "$0")/.."
# Go 1.26 is the last release whose programs run on macOS 12.
export GOTOOLCHAIN=go1.26.12
version=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' internal/ipc/ipc.go)
[ -n "$version" ]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() { # Go architecture, Apple architecture
	GOOS=darwin GOARCH=$1 CGO_ENABLED=0 \
		go build -trimpath -ldflags="-s -w" -o "$work/goevpn-helper-$2" ./cmd/goevpn-helper
	GOOS=darwin GOARCH=$1 CGO_ENABLED=1 CC="clang -arch $2 -mmacosx-version-min=12.0" \
		go build -trimpath -ldflags="-s -w" -o "$work/goevpn-$2" ./cmd/goevpn
	# The toolchain's compatibility libraries lack Intel code; macOS 12 does
	# not need them.
	swiftc -swift-version 5 -O -runtime-compatibility-version none \
		-target "$2-apple-macosx12.0" app/main.swift -o "$work/ui-$2"
}
build amd64 x86_64 & a=$!
build arm64 arm64 & b=$!
wait $a; wait $b

app="$work/GoeVPN.app"
# GoeVPN and goevpn are the same file name on a normal Mac disk, so they must
# never share a folder.
mkdir -p "$app/Contents/"{MacOS,Helpers,Resources} "$work/GoeVPN.iconset"
lipo -create "$work"/ui-{x86_64,arm64} -output "$app/Contents/MacOS/GoeVPN"
for p in goevpn goevpn-helper; do
	lipo -create "$work/$p-x86_64" "$work/$p-arm64" -output "$app/Contents/Helpers/$p"
done
sed "s/VERSION/$version/" app/Info.plist >"$app/Contents/Info.plist"

swiftc -swift-version 5 app/icon.swift -o "$work/icon"
for s in 16 32 128 256 512; do
	"$work/icon" "$work/GoeVPN.iconset/icon_${s}x${s}.png" $s
	"$work/icon" "$work/GoeVPN.iconset/icon_${s}x${s}@2x.png" $((2 * s))
done
iconutil -c icns "$work/GoeVPN.iconset" -o "$app/Contents/Resources/GoeVPN.icns"

# Ad-hoc signatures: Apple Silicon refuses to run unsigned code.
codesign --force --sign - "$app/Contents/Helpers/goevpn" "$app/Contents/Helpers/goevpn-helper"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"

# Make sure every program is the one its name says.
go version -m "$app/Contents/Helpers/goevpn" | grep -q 'path.goevpn/cmd/goevpn$'
go version -m "$app/Contents/Helpers/goevpn-helper" | grep -q 'path.goevpn/cmd/goevpn-helper$'
otool -L "$app/Contents/MacOS/GoeVPN" | grep -q AppKit

# The oldest system each part runs on is easy to get wrong unnoticed.
for f in "$app"/Contents/{MacOS,Helpers}/*; do
	for arch in x86_64 arm64; do
		min=$(vtool -arch $arch -show-build "$f" | awk '$1 == "minos" || $1 == "version" { print $2; exit }')
		case $min in 12.* | 11.* | 10.*) ;; *) echo "$f ($arch) needs macOS $min" >&2; exit 1 ;; esac
	done
done

mkdir -p dist
rm -rf dist/GoeVPN.app dist/GoeVPN.zip
cp -R "$app" dist/
ditto -c -k --keepParent "$app" dist/GoeVPN.zip
echo "Built dist/GoeVPN.zip, version $version"
scripts/dmg.sh
