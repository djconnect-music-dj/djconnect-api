/** Unmounted classifier: an ordinary ACK is storage evidence, not owner,
 * pair, issuer, consent or delivery authority. Never synthesizes an ACK. */
export interface OrdinaryWatchAckIdentity {
 readonly registrationId:string;
 readonly installationId:string;
 readonly userHash:string;
 readonly deviceId:string;
 readonly tokenHash:string;
 readonly realm:"production";
 readonly topic:string;
 readonly writeNonce:string;
}
export interface OrdinaryWatchPendingHostWitness extends OrdinaryWatchAckIdentity {
 readonly credentialId:string;
 readonly pairBinding:string;
 readonly pairGeneration:string;
 readonly profileBinding:string;
 readonly machineGeneration:number;
}
/** Call only after independently authenticating host evidence of the exact
 * acknowledged write. The ordinary receipt does not provide that evidence. */
export function matchesOrdinaryWatchPendingAnchor(
 row:Readonly<OrdinaryWatchAckIdentity & {
  clientType:string; categoriesJSON:string; disabled:number; invalid:number;
  receiptVersion:number; hasCurrentRevocation:boolean; hasRestoredMomentsRole:boolean;
 }> | null,
 host:Readonly<OrdinaryWatchPendingHostWitness> | null,
 credential:Readonly<{id:string;installationId:string}>,
 expectedTopic:string,
):boolean {
 return !!row&&!!host&&host.credentialId===credential.id&&row.installationId===credential.installationId
  &&row.installationId===host.installationId&&row.registrationId===host.registrationId
  &&row.userHash===host.userHash&&/^[a-f0-9]{64}$/.test(row.userHash)
  &&row.tokenHash===host.tokenHash&&/^[a-f0-9]{64}$/.test(row.tokenHash)
  &&row.deviceId===host.deviceId&&/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(row.deviceId)
  &&row.realm==="production"&&host.realm===row.realm&&row.topic===expectedTopic&&host.topic===row.topic
  &&row.writeNonce===host.writeNonce&&!!row.writeNonce&&!!row.registrationId
  &&row.clientType==="watchos"&&row.categoriesJSON==="[]"&&row.disabled===0&&row.invalid===0
  &&row.receiptVersion===1&&row.hasCurrentRevocation===false&&row.hasRestoredMomentsRole===false
  &&/^[a-f0-9]{64}$/.test(host.pairBinding)&&/^[a-f0-9]{32}$/.test(host.profileBinding)
  &&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(host.pairGeneration)
  &&Number.isSafeInteger(host.machineGeneration)&&host.machineGeneration>0;
}
