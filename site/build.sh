#!/bin/sh
# Builds the browser copy of the gate, then deploys the site: ./build.sh [deploy]
set -e
cd "$(dirname "$0")/.."
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o site/public/shipwitness.wasm ./cmd/wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" site/public/
if [ "$1" = deploy ]; then
  cd site && npx --yes wrangler@4.152.0 deploy
fi
