#!/bin/bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
: "${DJC_CORE_REPO:?set the read-only Core Git repository}"
: "${DJC_CORE_PYTHON:?set the qualified Core test Python executable}"
: "${DJC_RELAY_REPO:?set the read-only Relay Git repository}"
: "${DJC_RELAY_NODE_MODULES:?set the Relay dependency directory from the unchanged lockfile}"
core_revision="${DJC_CORE_REVISION:-}"
relay_input="${DJC_RELAY_TREE:?set the exact Relay commit or tree}"
[[ "$core_revision" =~ ^[0-9a-f]{40}$ && "$relay_input" =~ ^[0-9a-f]{40}$ ]] || {
  echo "Full immutable Core and Relay identifiers are required." >&2; exit 64;
}
relay_tree=$(git -C "$DJC_RELAY_REPO" rev-parse --verify "${relay_input}^{tree}")
test "$(git -C "$DJC_CORE_REPO" rev-parse --verify "${core_revision}^{commit}")" = "$core_revision"
core_patch=''
core_patch_sha='none'
if [ -n "${DJC_CORE_PATCH:-}" ]; then
  core_patch_sha="${DJC_CORE_PATCH_SHA256:?set the exact Core overlay SHA-256}"
  [[ "$core_patch_sha" =~ ^[0-9a-f]{64}$ ]]
  test "$("$DJC_CORE_PYTHON" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$DJC_CORE_PATCH")" = "$core_patch_sha"
  patch_dir=$(cd "$(dirname "$DJC_CORE_PATCH")" && pwd -P)
  core_patch="$patch_dir/$(basename "$DJC_CORE_PATCH")"
elif [ -n "${DJC_CORE_PATCH_SHA256:-}" ]; then
  echo "A patch digest cannot be supplied without its overlay." >&2; exit 64
fi
nodes=$(cd "$DJC_RELAY_NODE_MODULES" && pwd -P)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/djc-cross-runtime.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/core" "$scratch/relay"
git -C "$DJC_CORE_REPO" archive "$core_revision" | tar xf - -C "$scratch/core"
if [ -n "$core_patch" ]; then
  (cd "$scratch/core" && git apply --check "$core_patch" && git apply "$core_patch")
fi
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
# The proof is valid for only a few seconds. Begin its lifetime after
# Workerd starts and migrations finish, using a local test service binding.
export DJC_ACTIVITY_CAPTURE_SCRIPT="$here/capture-mounted-core-activity.py"
cp "$here/activity-fixture-binding.mjs" "$scratch/relay/activity-fixture-binding.mjs"
"$DJC_CORE_PYTHON" - "$scratch/relay" <<'PYTHON'
from pathlib import Path
import sys
root = Path(sys.argv[1])
config = (root / "vitest.config.mts").read_text()
anchor = "miniflare: {"
assert config.count(anchor) == 1
(root / "activity-fixture.config.mts").write_text(
    'import {captureActivity} from "./activity-fixture-binding.mjs";\n'
    + config.replace(anchor, anchor + "\n serviceBindings: { CORE_ACTIVITY_FIXTURE: captureActivity },", 1)
)
spec = root / "test/mounted-core-private-activity-bridge.spec.ts"
text = spec.read_text()
original = 'import fixture from "./mounted-core-private-activity-bridge.json";'
capture = 'const {proof,challenge,original,pairedOriginal,roleSPKI,coreSPKI,token}=fixture;'
assert text.count(original) == text.count(capture) == 1
spec.write_text(text.replace(original, "").replace(capture,
    'const reply=await env.CORE_ACTIVITY_FIXTURE.fetch("https://fixture.invalid/activity",{method:"POST"});\n'
    ' expect(reply.status).toBe(200);\n const fixture=await reply.json();\n ' + capture))
PYTHON
(cd "$scratch/relay" && ./node_modules/.bin/vitest run --config activity-fixture.config.mts --reporter=verbose --reporter=json --outputFile.json="$scratch/activity.test-result.json" --silent=false --disableConsoleIntercept  test/mounted-core-private-activity-bridge.spec.ts) | tee "$scratch/activity.log"
"$DJC_CORE_PYTHON" "$here/capture-mounted-core-watch.py"
(cd "$scratch/relay" && ./node_modules/.bin/vitest --reporter=verbose --reporter=json --outputFile.json="$scratch/watch.test-result.json" --silent=false --disableConsoleIntercept  --config qualification/watch-moment/restore/vitest.config.mts run -t shared-runtime-core) | tee "$scratch/watch.log"
export DJC_ASK_CAPTURE="$scratch/relay/test/mounted-core-ask.json"
"$DJC_CORE_PYTHON" "$here/capture-mounted-core-ask.py"
"$DJC_CORE_PYTHON" - "$scratch/relay/test/index.spec.ts" "$here/mounted-core-ask.spec.ts.in" <<'PYTHON'
from pathlib import Path
import sys
target, overlay = map(Path, sys.argv[1:])
source = target.read_text(encoding="utf-8")
anchor = 'describe("DJConnect API worker", () => {'
assert source.count(anchor) == 1, "review the changed Relay test fixture before applying the bridge"
target.write_text(
    source.replace(anchor, 'import mountedCoreAsk from "./mounted-core-ask.json";\n\n' + anchor + "\n" + overlay.read_text(), 1),
    encoding="utf-8",
)
PYTHON
(cd "$scratch/relay" && ./node_modules/.bin/vitest run --reporter=verbose --reporter=json --outputFile.json="$scratch/ask.test-result.json" test/index.spec.ts -t "joint-offline: Core private Ask DJ")
export DJC_WIDGET_CAPTURE="$scratch/relay/test/mounted-core-widget.json"
"$DJC_CORE_PYTHON" "$here/capture-mounted-core-widget.py"
"$DJC_CORE_PYTHON" - "$scratch/relay/test/surface-composition.spec.ts" "$here/mounted-core-widget.spec.ts.in" <<'PYTHON'
from pathlib import Path
import sys
target, overlay = map(Path, sys.argv[1:])
source = target.read_text(encoding="utf-8")
anchor = 'const NOW = Math.floor(Date.now()/1000)*1000'
assert source.count(anchor) == 1, "review the changed widget test fixture before applying the bridge"
target.write_text(
    'import mountedCoreWidget from "./mounted-core-widget.json";\n' +
    source.replace(anchor, 'const NOW = mountedCoreWidget.clock_ms', 1) + overlay.read_text(),
    encoding="utf-8",
)
PYTHON
(cd "$scratch/relay" && ./node_modules/.bin/vitest run --reporter=verbose --reporter=json --outputFile.json="$scratch/widget.test-result.json" test/surface-composition.spec.ts -t "joint-offline: Core WidgetKit")
export DJC_NATIVE_WIDGET_CAPTURE="$scratch/relay/test/mounted-core-native-widget.json"
"$DJC_CORE_PYTHON" "$here/capture-mounted-core-native-widget.py"
"$DJC_CORE_PYTHON" - "$scratch/relay/test/native-installation-surface.spec.ts" <<'PYTHON'
from pathlib import Path
import sys
target = Path(sys.argv[1])
source = target.read_text(encoding="utf-8")
replacements = [
    ('function registration() {', 'let currentNativeWidget: typeof mountedCoreNativeWidget.ios | undefined;\nfunction registration() {\n if (currentNativeWidget) return currentNativeWidget.register;'),
    ('+"/3/device/"+"01".repeat(32));', '+"/3/device/"+(currentNativeWidget?currentNativeWidget.register.apns_token:"01".repeat(32)));'),
    (' const role=projectWidgetRole(platform)!;', ' currentNativeWidget=mountedCoreNativeWidget[platform];\n const role=projectWidgetRole(platform)!;'),
    (' const bearerToken=new Headers(provider.mock.calls[0]?.[1]?.headers)', ' if (currentNativeWidget) expect(JSON.parse(String(provider.mock.calls[0]?.[1]?.body))).toEqual({aps:{"content-changed":true}});\n const bearerToken=new Headers(provider.mock.calls[0]?.[1]?.headers)'),
    ('original_grant_expires_at_ms:Date.now()+100_000,target:', 'original_grant_expires_at_ms:currentNativeWidget?currentNativeWidget.register.expires_at_ms:Date.now()+100_000,target:'),
    ('expect((await run(post("/v1/push/surface/event",{...coordinate(registration()),event:"widget_reload"},bearer))).status).toBe(200);',
     'const signal = currentNativeWidget ? currentNativeWidget.event : {...coordinate(registration()),event:"widget_reload"};\n expect((await run(post("/v1/push/surface/event",signal,bearer))).status).toBe(200);'),
]
for old, new in replacements:
    assert source.count(old) == 1, "review the changed native Watch fixture before applying the bridge"
    source = source.replace(old, new, 1)
target.write_text('import mountedCoreNativeWidget from "./mounted-core-native-widget.json";\n'+source, encoding="utf-8")
PYTHON
(cd "$scratch/relay" && ./node_modules/.bin/vitest run --reporter=verbose --reporter=json --outputFile.json="$scratch/native-widget.test-result.json" test/native-installation-surface.spec.ts -t "uses actual native first-key, protected project role and final Widget APNs fence")
export DJC_ORDINARY_ALERT_CAPTURE="$scratch/relay/test/mounted-core-ordinary-alerts.json"
"$DJC_CORE_PYTHON" "$here/capture-mounted-core-ordinary-alerts.py"
cp "$here/mounted-core-ordinary-alerts.spec.ts.in" "$scratch/relay/test/mounted-core-ordinary-alerts.spec.ts"
(cd "$scratch/relay" && ./node_modules/.bin/vitest run --reporter=verbose --reporter=json --outputFile.json="$scratch/ordinary-alert-wire.test-result.json" test/mounted-core-ordinary-alerts.spec.ts)
if [ -n "${DJC_EVIDENCE_DIR:-}" ]; then
 test -d "$DJC_EVIDENCE_DIR"
 "$DJC_CORE_PYTHON" "$here/capture_provider_bodies.py" "$scratch" "$DJC_EVIDENCE_DIR"
 "$DJC_CORE_PYTHON" "$here/report-mounted-qualification.py" --scratch "$scratch" \
  --output "$DJC_EVIDENCE_DIR/local-qualification-summary.json" --core "$core_revision" --relay-tree "$relay_tree"
fi
