import {momentAlertTopics} from "../watch-moment/service";
import type {WatchDispatchScope} from "./dispatch-identity";
import type {WatchPreferenceState} from "./restore-authority";

interface CurrentWatchMomentRegistration {
 id:string;
 token_hash:string;
 owner:string;
 device:string;
 realm:"sandbox"|"production";
}

/** Read exact matching living issuer, receiver, credential and native token
 * together. D1 alone is never authority; the caller checks its stable owner. */
export async function readCurrentWatchMomentFacts(db:D1Database,scope:WatchDispatchScope,credentialId:string,
 haUserHash:string,deviceId:string,realm:"sandbox"|"production") {
 const topic=momentAlertTopics.watchos;
 const rows=await db.prepare(`SELECT p.revision,p.operation,p.body_hash,p.enabled,p.sealed,r.id,
  r.ha_user_hash AS owner,r.device_id AS device,r.apns_token_hash AS token_hash,r.apns_environment AS realm
  FROM watch_lifecycle_preference p JOIN watch_lifecycle_issuer w ON w.installation=p.installation AND w.epoch=p.epoch
  JOIN install_tokens i ON i.id=? AND i.ha_install_id=p.installation AND i.disabled=0
  JOIN registrations r ON r.ha_install_id=p.installation AND r.ha_user_hash=? AND r.device_id=?
  WHERE p.installation=? AND p.receiver=? AND p.incarnation=? AND p.epoch=? AND p.retired=0 AND
  w.key_fingerprint=? AND w.scope='watch-lifecycle' AND w.active=1 AND r.client_type='watchos' AND r.disabled=0 AND r.invalid=0
  AND r.apns_environment=? AND r.topic=? AND r.app_bundle_id=? LIMIT 2`)
  .bind(credentialId,haUserHash,deviceId,scope.installation,scope.receiver,scope.incarnation,
   scope.epoch,scope.key_fingerprint,realm,topic,topic).all<WatchPreferenceState&CurrentWatchMomentRegistration>();
 return rows.results.length===1?rows.results[0]??null:null;
}
