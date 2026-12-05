#!/bin/sh
# Create a compressed disk image containing CIPHER.app, an Applications link and README.txt.
# Usage: packaging/macos/make_dmg.sh <version> <arch>     (run after packaging/build_desktop.py)
set -eu
VERSION="$1"
ARCH="$2"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$HERE/dist"
STAGE="$DIST/dmg-staging"
OUT="$DIST/CIPHER-$VERSION-macos-$ARCH.dmg"
rm -rf "$STAGE" "$OUT"
mkdir -p "$STAGE"
ditto "$DIST/CIPHER.app" "$STAGE/CIPHER.app"
ln -s /Applications "$STAGE/Applications"
cp "$HERE/PACKAGE_README.txt" "$STAGE/README.txt"
hdiutil create -volname "CIPHER $VERSION" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$OUT"
rm -rf "$STAGE"
echo "$OUT"
