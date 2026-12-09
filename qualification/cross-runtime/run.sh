#!/bin/bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
: "${DJC_CORE_REPO:?set the read-only Core Git repository}"
: "${DJC_CORE_PATCH:?set the exact combined Core review patch}"
: "${DJC_CORE_PYTHON:?set the qualified Core test Python executable}"
: "${DJC_RELAY_REPO:?set the read-only Relay Git repository}"
: "${DJC_RELAY_NODE_MODULES:?set the Relay dependency directory from the unchanged lockfile}"
core_revision="${DJC_CORE_REVISION:-461ac66f06aa40545ebf90146563a624e7acee6c}"
core_patch_sha="${DJC_CORE_PATCH_SHA256:-b7514a324d3c16d7355e3bc4f47e38363d8fdc1c95858592f656e9ccee64338f}"
relay_input="${DJC_RELAY_TREE:-1da1baa2a8e1ca0106f406836364a56489a88262}"
relay_tree=$(git -C "$DJC_RELAY_REPO" rev-parse --verify "${relay_input}^{tree}")
test "$(git -C "$DJC_CORE_REPO" rev-parse --verify "${core_revision}^{commit}")" = "$core_revision"
test "$("$DJC_CORE_PYTHON" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$DJC_CORE_PATCH")" = "$core_patch_sha"
patch_dir=$(cd "$(dirname "$DJC_CORE_PATCH")" && pwd -P)
core_patch="$patch_dir/$(basename "$DJC_CORE_PATCH")"
nodes=$(cd "$DJC_RELAY_NODE_MODULES" && pwd -P)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/djc-cross-runtime.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/core" "$scratch/relay"
git -C "$DJC_CORE_REPO" archive "$core_revision" | tar xf - -C "$scratch/core"
(cd "$scratch/core" && git apply --check "$core_patch" && git apply "$core_patch")
git -C "$DJC_RELAY_REPO" archive "$relay_tree" | tar xf - -C "$scratch/relay"
cp "$here/private-activity.spec.ts.in" "$scratch/relay/test/mounted-core-private-activity-bridge.spec.ts"
ln -s "$nodes" "$scratch/relay/node_modules"
watch_test_before="${DJC_WATCH_FIXTURE_SHA256:-bf5e9829dd39e95d32fe5d25296cd569714aa9b7ef62c76342e9c01ec577dc7b}"
test "$("$DJC_CORE_PYTHON" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$scratch/relay/qualification/watch-moment/restore/native-channel.case.ts")" = "$watch_test_before"
(cd "$scratch/relay" && git apply --unidiff-zero --check "$here/native-watch.case.patch" &&
 git apply --unidiff-zero "$here/native-watch.case.patch")
printf 'Exact inputs: Core %s + %s; Relay tree %s\n' "$core_revision" "$core_patch_sha" "$relay_tree"
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$scratch/core"
export DJC_ACTIVITY_CAPTURE="$scratch/relay/test/mounted-core-private-activity-bridge.json"
export DJC_WATCH_CAPTURE="$scratch/relay/qualification/watch-moment/restore/mounted-core-watch-bridge.json"
"$DJC_CORE_PYTHON" "$here/capture-mounted-core-activity.py"
(cd "$scratch/relay" && ./node_modules/.bin/vitest run --reporter=verbose --silent=false --disableConsoleIntercept  test/mounted-core-private-activity-bridge.spec.ts) | tee "$scratch/activity.log"
"$DJC_CORE_PYTHON" "$here/capture-mounted-core-watch.py"
(cd "$scratch/relay" && ./node_modules/.bin/vitest --reporter=verbose --silent=false --disableConsoleIntercept  --config qualification/watch-moment/restore/vitest.config.mts run -t shared-runtime-core) | tee "$scratch/watch.log"
if [ -n "${DJC_EVIDENCE_DIR:-}" ]; then
 test -d "$DJC_EVIDENCE_DIR"
 "$DJC_CORE_PYTHON" "$here/capture_provider_bodies.py" "$scratch" "$DJC_EVIDENCE_DIR"
fi
