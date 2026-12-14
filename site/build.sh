#!/bin/sh
# Builds the browser copy of the gate, then deploys the site: ./build.sh [deploy]
set -e
cd "$(dirname "$0")/.."
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o site/public/deployvouch.wasm ./cmd/wasm
go run ./cmd/walkthroughs > site/public/role-examples.json
cp testdata/gcp-k8s-plan.json site/public/example-gcp-k8s-plan.json
cp scripts/install.sh site/public/install.sh
rm -f site/public/demo.gif site/public/demo.png
root="$(go env GOROOT)"
cp "$root/lib/wasm/wasm_exec.js" site/public/ 2>/dev/null || cp "$root/misc/wasm/wasm_exec.js" site/public/
if [ "$1" = deploy ]; then
  cd site
  npx --yes wrangler@4.152.0 d1 execute shipwitness --remote --file schema.sql
  npx --yes wrangler@4.152.0 deploy
fi
