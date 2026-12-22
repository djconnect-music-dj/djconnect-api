import { installationNativePolicy, widgetAppleAttestationPolicies } from "./installation-policy";
import { canonical } from "../surface-push/wire";
import type { NativeAppleEvidencePolicy } from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import {readProjectMacWidgetReleaseByCDHash} from "./project-release-catalog";
import {projectMacWidgetApplePolicy,verifyProjectWidgetRole} from "./project-widget-role";
import { createWidgetFirstKeyAppleVerifier,readVerifiedFirstKeyApplePolicy } from "./first-key-apple";
import { createWidgetFirstKeyHandler, createWidgetFirstKeyRetirementHandler, type WidgetFirstKeyPolicy } from "./first-key-service";
import type { FirstKeyPairBinding } from "./first-key-wire";
import { authenticateInstallation } from "./installation-publisher";
import { logRegistrationFailure } from "./registration-diagnostics";
import { SurfaceError } from "../surface-push/wire";

interface SelectedApplePolicy {
 readonly id: string;
 readonly expiresAt: number | null;
 readonly apple: Readonly<NativeAppleEvidencePolicy>;
}
interface Original extends FirstKeyPairBinding { operation_id: string }
const nowSQL = "CAST(unixepoch('subsec') * 1000 AS INTEGER)";

/** Native proof policy comes from the trusted signed-app composition, not JSON.
 * Publication is not enrollment. Only the existing Apple/Core crypto verifier
 * and first-key journal can produce a registration receipt.
 */
export function createInstallationFirstKey(db: D1Database, origin: string, current: () => boolean,
 selected?: Readonly<SelectedApplePolicy>, projectAuthority?:string) {
 return async (request: Request) => {
  let registering = false;
  let phase = "select_apple_policy";
  try {
   const path = new URL(request.url).pathname;
   registering = path === "/v1/push/native/key/register" && request.method === "POST";
   const retiring = path === "/v1/push/native/key/retire";
   if (retiring) {
    // Closing an exact historical original is independent of positive signed-app
    // policy expiry. Credential and original publication checks remain mandatory.
    const credential = await authenticateInstallation(request, db, current);
    return await createWidgetFirstKeyRetirementHandler(db, origin, event => {
     if (!current() || request.signal.aborted || event.install_credential_id !== credential.id) return null;
     return { sql: `EXISTS(SELECT 1 FROM install_tokens i
       WHERE i.id=? AND i.token_hash=? AND i.ha_install_id=? AND i.disabled=0)
       AND (NOT EXISTS(SELECT 1 FROM native_installation_pair_publications p WHERE p.credential_id=? AND p.operation_id=?)
       OR EXISTS(SELECT 1 FROM native_installation_pair_publications p
        WHERE p.credential_id=? AND p.operation_id=? AND p.pairing_generation=? AND p.pair_binding=?
        AND p.owner_binding=? AND p.device_binding=? AND p.core_key_thumbprint=? AND p.request_expires_at_ms=?))`,
      values: [credential.id, credential.token_hash, credential.ha_install_id,
       credential.id, event.operation_id, credential.id, event.operation_id,
       event.pairing_generation, event.pair_binding, event.owner_binding, event.device_binding,
       event.core_key_thumbprint, event.request_expires_at_ms] };
    }, "installation")(request);
   }
   if (!selected || selected.id !== installationNativePolicy.id ||
       selected.expiresAt !== installationNativePolicy.expiresAt ||
       canonical(selected.apple) !== canonical(installationNativePolicy.apple) ||
       !current())
    throw new SurfaceError(503, "native_first_key_policy_unavailable");
   phase = "installation_authentication";
   const credential = await authenticateInstallation(request, db, current);
   phase = "initialize_registration";
   const live = () => current() && !request.signal.aborted;
   const query = (original: Original, retirementDeadline?: number) => ({
    sql: `EXISTS (SELECT 1 FROM native_installation_pair_publications p
      JOIN install_tokens i ON i.id=p.credential_id
      WHERE p.credential_id=? AND i.token_hash=? AND i.ha_install_id=? AND i.disabled=0
      AND p.operation_id=? AND p.pairing_generation=? AND p.pair_binding=?
      AND p.owner_binding=? AND p.device_binding=? AND p.core_key_thumbprint=?
      ${retirementDeadline === undefined ? `AND p.request_expires_at_ms > ${nowSQL}
      AND NOT EXISTS (SELECT 1 FROM native_installation_consent_withdrawals w
       WHERE w.credential_id=p.credential_id AND w.pair_binding=p.pair_binding
       AND w.through_revision>=p.consent_revision)
      AND NOT EXISTS (SELECT 1 FROM native_installation_key_retirements r
       WHERE r.credential_id=p.credential_id AND r.pair_binding=p.pair_binding)` : "AND p.request_expires_at_ms=?"}
      )`,
    values: [credential.id, credential.token_hash, credential.ha_install_id,
     original.operation_id, original.pairing_generation, original.pair_binding,
     original.owner_binding, original.device_binding, original.core_key_thumbprint,
     ...(retirementDeadline === undefined ? [] : [retirementDeadline])],
   });
   const verifyApple = widgetAppleAttestationPolicies.map(policy => createWidgetFirstKeyAppleVerifier(policy));
   const projectMacVerifier=projectAuthority&&createWidgetFirstKeyAppleVerifier(projectMacWidgetApplePolicy,undefined,true,
    async (hash,signal)=>(await readProjectMacWidgetReleaseByCDHash(db,projectAuthority,hash,signal)).signedBuild);
   const policy: WidgetFirstKeyPolicy = {
    id: selected.id, expiresAt: selected.expiresAt, isCurrent: live,
    async isPairCurrent(credentialId, original) {
     if (credentialId !== credential.id || !live()) return false;
     const guard = query(original);
     return !!await db.prepare(`SELECT 1 WHERE ${guard.sql}`).bind(...guard.values).first() && live();
    },
    pairSqlGuard(credentialId, original) {
     return credentialId === credential.id && live() ? query(original) : { sql: "0", values: [] };
    },
    // Verifier results carry the Apple-signed app identity. The role
    // endpoints bind the requested platform to that stored identity.
    async verifyApple(...proof) {
     for (const verify of verifyApple) {
      const evidence = await verify(...proof);
      if (evidence) return evidence;
     }
     if(projectMacVerifier&&projectAuthority){
      const evidence=await projectMacVerifier(...proof);
      const exact=readVerifiedFirstKeyApplePolicy(evidence);
      if(!exact||exact.verified_app_attest_environment!=="production")return false;
      try {
       const release=await verifyProjectWidgetRole(db,projectAuthority,"macos",exact.bundle_version,proof[4]);
       if(exact.mac_cdhash_sha256!==release.macCDHashSha256)return false;
       return live()?evidence:false;
      } catch {return false;}
     }
     return false;
    },
   };
   return await createWidgetFirstKeyHandler(db, origin, live, policy, async (_request, decision) => {
    if (!live() || decision.install_credential_id !== credential.id) return false;
    const guard = query(decision);
    return !!await db.prepare(`SELECT 1 WHERE ${guard.sql}`).bind(...guard.values).first() && live();
   }, "installation")(request);
  } catch (error) {
   if (registering) logRegistrationFailure("widget_first_key", phase, error, request);
   return Response.json({ error: error instanceof SurfaceError ? error.code : "native_first_key_unavailable" }, {
    status: error instanceof SurfaceError ? error.status : 503,
    headers: { "cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff" },
   });
  }
 };
}
