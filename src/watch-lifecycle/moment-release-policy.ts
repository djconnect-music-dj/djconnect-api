/** Shared exact native Watch release scope; deliberately independent of proof parsing. */
import {closed,hex} from "../surface-push/issuer-wire";
import {need} from "../surface-push/wire";
import {momentAlertTopics} from "../watch-moment/service";

export const watchMomentRole="watch_moment_alert";
const topic=momentAlertTopics.watchos;
const team="ZEML4LPXH4";
export interface ProtectedWatchMomentRelease {
 platform:"watchos";
 bundle_id:string;
 team_id:string;
 signed_build:string;
 distribution:"development"|"testflight";
 apns_environment:"sandbox"|"production";
 protected_release_receipt_sha256:string;
}

/** Policy supplied by a protected release reader on the private owner. The
 * claimed device/app identity never selects a policy. Development and
 * TestFlight use different AAGUIDs, receipts and Apple validation categories. */
export function watchMomentProtectedApplePolicy(release:Readonly<ProtectedWatchMomentRelease>) {
 closed(release,["platform","bundle_id","team_id","signed_build","distribution","apns_environment","protected_release_receipt_sha256"]);
 hex(release.protected_release_receipt_sha256);
 need(release.platform==="watchos"&&release.bundle_id===topic&&release.team_id===team&&
  typeof release.signed_build==="string"&&/^[1-9][0-9]{0,19}$/.test(release.signed_build)&&
  (release.apns_environment==="sandbox"&&release.distribution==="development"||
   release.apns_environment==="production"&&release.distribution==="testflight"));
 return Object.freeze({profile:"host_wake_apple_properties_attestation_v2",app_identifier:`${team}.${topic}`,
  app_attest_environment:release.apns_environment==="sandbox"?"development":"production",bundle_version:release.signed_build,
  launch_validation_category_b64:release.apns_environment==="sandbox"?"AwAAAA==":"AgAAAA=="});
}
