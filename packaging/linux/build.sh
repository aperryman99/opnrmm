#!/usr/bin/env bash
# Builds the DEB and RPM packages into out/ from the binaries in dist/.
# Usage: packaging/linux/build.sh VERSION   (needs nfpm on the PATH)
set -euo pipefail
cd "$(dirname "$0")/../.."
export VERSION=${1#v} ARCH
mkdir -p out
for ARCH in amd64 arm64; do
  for app in server agent; do
    for fmt in deb rpm; do
      nfpm package -f packaging/linux/$app.yaml -p $fmt -t "out/opnrmm-$app-$VERSION-linux-$ARCH.$fmt"
    done
  done
done
