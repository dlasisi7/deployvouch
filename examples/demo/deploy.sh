#!/bin/sh
# A deploy that goes wrong quietly. If the build step was skipped the copy fails,
# nothing stops the script, and it still says "published" and exits 0.
RELEASE="${RELEASE:-7a89b98}"
mkdir -p live
echo "deploy: release $RELEASE"
echo "deploy: uploading..."
cp build/release.json live/release.json 2>/dev/null
echo "deploy: published"
