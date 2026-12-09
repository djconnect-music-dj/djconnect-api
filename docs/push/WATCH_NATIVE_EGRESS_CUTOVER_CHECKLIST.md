# Native Watch egress cutover checklist (default closed)

This is qualification and operator evidence, not deploy instructions or approval. No current
Worker binding, signer, APNs key or external route is created by this source. HA-dev is the first
test installation; both realms share the design without per-HA Worker, D1 or inbound route.

## Source and public readback

Public `GET https://api.djconnect.dev/health` returned release
`20f342d30eb8f3baa96470596dd4119b10ce505f` (4.1.0, Cloudflare Worker) on 2026-12-09.
This does not enumerate other signed Workers, previews, secrets, Apple topic privileges or old
in-flight requests. Main's `Validate` run 48071503463 and Watch source 48071503340 succeeded.
Neither was operational egress custody proof.

| Source path | Existing boundary | Cutover requirement |
| --- | --- | --- |
| `src/index.ts`, `src/handlers/push.ts`, `src/services/pushDelivery.ts` | `/v1/push/event` accepts existing Ask DJ event shapes, including Watch ordinary and exact targeted/private variants. Direct old sender uses the physical Watch alert topic/token. Negative provider replies therefore concern the same recipient even though this is not Moments. | Preserve validated producer contract. At protected pickup, send via separate signed Watch Ask role and the same exact provider-order actor. No fallback to a Watch-capable key if the protected pickup fails. |
| `src/watch-moment/dispatch.ts`, `portable-composition.ts` | App and portable public Moments routes resolve iOS or macOS only; native watchOS is not mounted. iPhone alerts mirrored by watchOS are still iOS topic sends. | Keep these paths and their separate keys/policies unchanged; never consider a mirrored alert evidence of native Watch delivery. |
| `src/watch-lifecycle/private-entrypoint.ts`, `deployment/watch-lifecycle/*.closed.jsonc` | Candidate named preference/restore bridge; draft configs have no routes or previews. | Preference control is not a Watch provider ingress. Don't use that former HA-specific model, a permission checkbox, or a deploy artifact as proof of exclusive provider key custody. |
| `src/watch-lifecycle/protected-shared-watch-publication.ts`, `shared-watch-provider-order.ts` | Native Moments candidate only. Exact enrollment, signed publication, confirmed consent, same actor, real registration marker and own provider order. No standard root production DO export/binding. | Default off until actual private signed role credentials, joined current marker, source/realm approval, and same-actor egress exclusivity are verified. |
| `src/watch-lifecycle/shared-watch-ask-dj-egress.ts` | Separate private Ask-only egress verifier seam; no issuer, HTTP mount, or key access. Checks exact pair/realm/marker, ask-specific payload and grant, one-use schedule and provider order. | Trusted producer/gateway must mint grants only after existing Ask authorization and exact native owner resolution. Ask receipts and private pull remain their own channel; no Moments consent implication. |
| Widget/Smart Stack, Live Activity and wake helpers | Separate topics and/or push type, recipient custody and roles. A Watch widget is not an alert send. | Verify their existing platform/realm/role independently. Don't repurpose their signing/attestation as Watch alert authority. |

## Ordered evidence before activation

1. **Inventory** every provider-enabled active/previous deployment, version percentage, preview,
   custom domain/routes, service binding, cron/queue consumer, operational sender, and credentials
   by role, realm and Apple topic privilege. Include encrypted secret binding **names and opaque
   control fingerprints only**, not values/tokens. Enumerate rollback revisions and Apple team or
   related keys with Watch-topic privilege too. A missing dashboard value is unknown, not zero.
2. **Prepare without effect.** Apply only the reviewed additive 0039 in the approved environment,
   read back the exact migration and empty markers, stage one shared private named actor plus
   two distinct Ask/Moments role issuers, exact paired-device/catalog proofs, and no APNs permission.
   Positive markers require independently verified native owner; D1 alone is never authorization.
3. **Prove the old credential cannot issue native Watch alerts.** Apple per-topic, per-realm
   keys permit making Watch alert capability private to the approved provider owner. Any still-valid
   team-wide or related key with Watch-topic capability in legacy Workers invalidates the proof.
   A rollout percentage or absence of route is not sufficient. Inventory and, only with approval,
   replace/restrict/revoke old key capability, drain old scheduled/in-flight requests and prove no
   legacy principal can access the new capability. Preserve unrelated topic traffic and do not
   silently drop native Watch Ask DJ. A role-scoped ingress plus an unrestricted shared signing
   key is not defense-in-depth against mixed-version bypass.
4. **Exercise crossed roles on real local bindings first.** Distinct Ask and Moments signed
   grants to one stable actor and exact Watch registration; ask private/reply/create signals stay
   Ask-only, Moments requires its independently confirmed consent. Wrong realm, issuer, pair,
   install/nonce, scope, payload, removed binding, replay, and older scheduled revision all deny.
   Hold a mock provider response barrier; queue both roles; return 410/BadDeviceToken; no later
   provider entry, including previously queued attempts. Repeat reversed; assert actual old signer
   can't reach the provider, not that a new-code marker eventually appears. Restart with unknown
   outcome; still closed. Verify two independent HA installations against the same relay.
5. **Authorize exact first physical test.** Separately qualify development/sandbox then, only on
   applicable signed TestFlight evidence, production APNs; prove physical Watch native delivery
   versus mirrored iPhone separately. Record provider accepted, device receipt and visible
   presentation as three distinct facts. Test one exact scope/readback, revoke/retire, and reverse
   test without flipping other channels or using a fallback provider.
6. **Rollback proof.** Stop new enrollment and actor publication/Ask transport before rollback,
   drain admitted egress, keep D1 protection and durable provider fences, restore approved
   unrelated keys/routes only. If old Watch-topic access would be reintroduced, protected Watch
   activation stays off until exclusivity is re-proven. Never clear a pending/unknown actor result
   with a timer or duplicate D1 reads.

Apple documents topic-specific key and existing legacy key coverage:
https://developer.apple.com/documentation/UserNotifications/establishing-a-token-based-connection-to-apns
