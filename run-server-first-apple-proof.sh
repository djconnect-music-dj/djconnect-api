#!/bin/bash
# Real local Workerd / D1; no wrangler deploy/dev, cloud binding or provider URLs.
set -euo pipefail
cd "$(dirname "$0")"
test "$(git rev-parse HEAD)" = 6f6ae6b430447369c213500fb11ff22f9d800148
exec ./node_modules/.bin/vitest run --config vitest.server-first-offline.config.mts --maxWorkers 3 \
    test/server-first-apple-deny.spec.ts \
    test/moment-outbound-proof.spec.ts test/apple-project-release-catalog.spec.ts test/native-installation-surface.spec.ts \
    test/ordinary-activitykit-update-runtime.spec.ts test/ordinary-activitykit-target.spec.ts \
    test/watch-access-ingress.spec.ts test/project-watch-release.spec.ts test/watch-dispatch-identity.spec.ts \
    test/surface-provider.spec.ts test/surface-issuer-dispatch.spec.ts test/watch-moment-native-admission.spec.ts \
    test/shared-watch-publication.spec.ts test/index.spec.ts
