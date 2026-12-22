#!/usr/bin/env bash
# Builds the universal (Apple silicon + Intel) macOS installers into out/ from dist/.
# Usage: packaging/macos/build.sh VERSION   (macOS only)
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION=${1#v}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p out "$work"/{server,agent}/root "$work/pkgs"

universal() { # name dir dest
  mkdir -p "$(dirname "$3")"
  lipo -create "$2/$1-darwin-amd64" "$2/$1-darwin-arm64" -output "$3"
  chmod 755 "$3"
}
universal opnrmm-server dist/servers "$work/server/root/usr/local/opnrmm/opnrmm-server"
mkdir -p "$work/server/root/usr/local/opnrmm/agents"
install -m 755 dist/agents/* "$work/server/root/usr/local/opnrmm/agents/"
universal opnrmm-agent dist/agents "$work/agent/root/usr/local/bin/opnrmm-agent"

for app in server agent; do
  id=com.github.aperryman99.opnrmm.$app
  chmod 755 packaging/macos/$app/scripts/postinstall
  pkgbuild --root "$work/$app/root" --identifier "$id" --version "$VERSION" \
    --scripts packaging/macos/$app/scripts --ownership recommended "$work/pkgs/$app.pkg"
  cat > "$work/$app.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>OPNRMM $app</title>
  <options customize="never" require-scripts="false" hostArchitectures="arm64,x86_64"/>
  <domains enable_localSystem="true"/>
  <volume-check><allowed-os-versions><os-version min="12.0"/></allowed-os-versions></volume-check>
  <conclusion file="conclusion.html" mime-type="text/html"/>
  <choices-outline><line choice="main"/></choices-outline>
  <choice id="main" title="OPNRMM $app"><pkg-ref id="$id"/></choice>
  <pkg-ref id="$id" version="$VERSION">$app.pkg</pkg-ref>
</installer-gui-script>
XML
  productbuild --distribution "$work/$app.xml" --resources packaging/macos/$app/resources \
    --package-path "$work/pkgs" "out/opnrmm-$app-$VERSION-macos-universal.pkg"
done
