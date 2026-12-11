#!/bin/bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
: "${DJC_RELAY_REPO:?set the Git repository}"
: "${DJC_RELAY_TREE:?set the exact Relay commit or tree}"
: "${DJC_RELAY_NODE_MODULES:?set dependencies installed from the exact lockfile}"
[[ "$DJC_RELAY_TREE" =~ ^[a-f0-9]{40}$ ]]
tree=$(git -C "$DJC_RELAY_REPO" rev-parse --verify "${DJC_RELAY_TREE}^{tree}")
nodes=$(cd "$DJC_RELAY_NODE_MODULES" && pwd -P)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/djc-watch-positive.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
git -C "$DJC_RELAY_REPO" archive "$tree" | tar xf - -C "$scratch"
compare() { test "$(node -e 'const fs=require("node:fs"); process.stdout.write(require("node:crypto").createHash("sha256").update(fs.readFileSync(process.argv[1])).digest("hex"))' "$1")" = "$2"; }
compare "$nodes/../package-lock.json" "$(node -e 'const fs=require("node:fs"); process.stdout.write(require("node:crypto").createHash("sha256").update(fs.readFileSync(process.argv[1])).digest("hex"))' "$scratch/package-lock.json")"
compare "$scratch/qualification/watch-moment/shared-machine-ingress.check.mjs" 4e21970a9727e655250344d112a895914d4b945e2d0c71d48bc68801a10d8ecd
compare "$scratch/qualification/watch-moment/restore/native-channel.case.ts" bf5e9829dd39e95d32fe5d25296cd569714aa9b7ef62c76342e9c01ec577dc7b
ln -s "$nodes" "$scratch/node_modules"
cd "$scratch"
git apply --unidiff-zero --check "$here/watch-positive-runtime.patch"
git apply --unidiff-zero "$here/watch-positive-runtime.patch"
printf 'Relay test tree %s (local diagnostic, not release authorization)\n' "$tree"
DJC_WATCH_EDGE_WORKERD=1 node --test qualification/watch-moment/shared-machine-ingress.check.mjs
node node_modules/vitest/vitest.mjs run --config qualification/watch-moment/restore/vitest.config.mts
