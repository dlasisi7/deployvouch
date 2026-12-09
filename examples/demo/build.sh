#!/bin/sh
RELEASE="${RELEASE:-7a89b98}"
mkdir -p build
printf '{"sha":"%s"}\n' "$RELEASE" > build/release.json
echo "build: release $RELEASE"
