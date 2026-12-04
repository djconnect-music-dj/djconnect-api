import { bytes, closed, hex, id } from "../surface-push/issuer-wire";
import { canonical, need } from "../surface-push/wire";

export const ordinaryOriginAudience = "djconnect-host-wake-ordinary-paired-origin";
const domain = "DJC-HOST-WAKE-ORDINARY-PAIRED-ORIGIN-V1";
const originalFields = [
 "version", "ha_install_id", "transport_operation_id", "pairing_generation",
 "role_operation_id", "selected_ha_origin_sha256", "session_binding_sha256",
 "consent_generation", "original_authorize_request_sha256", "issued_at_ms", "expires_at_ms",
] as const;
const challengeFields = ["version", "audience", "challenge_id", "nonce_b64url", "expires_at_ms"] as const;

export interface OrdinaryOriginOriginal {
 readonly version: 1;
 readonly ha_install_id: string;
 readonly transport_operation_id: string;
 readonly pairing_generation: string;
 readonly role_operation_id: string;
 readonly selected_ha_origin_sha256: string;
 readonly session_binding_sha256: string;
 readonly consent_generation: string;
 readonly original_authorize_request_sha256: string;
 readonly issued_at_ms: number;
 readonly expires_at_ms: number;
}
export interface OrdinaryOriginChallenge {
 readonly version: 1;
 readonly audience: typeof ordinaryOriginAudience;
 readonly challenge_id: string;
 readonly nonce_b64url: string;
 readonly expires_at_ms: number;
}

export function decodeOrdinaryOriginOriginal(input: unknown, now: number): OrdinaryOriginOriginal {
 closed(input, originalFields);
 need(input.version === 1);
 for (const field of ["ha_install_id", "transport_operation_id", "pairing_generation", "role_operation_id", "consent_generation"]) {
  id(input[field]);
 }
 for (const field of ["selected_ha_origin_sha256", "session_binding_sha256", "original_authorize_request_sha256"]) {
  hex(input[field]);
 }
 const issued = input.issued_at_ms;
 const expires = input.expires_at_ms;
 need(typeof issued === "number" && Number.isSafeInteger(issued) && issued > now - 15_000 && issued <= now + 1000);
 need(typeof expires === "number" && Number.isSafeInteger(expires) && expires > Math.max(now, issued) && expires <= issued + 15_000);
 return Object.freeze({ ...input }) as unknown as OrdinaryOriginOriginal;
}

export function decodeOrdinaryOriginChallenge(
 input: unknown, now: number, original: OrdinaryOriginOriginal,
): OrdinaryOriginChallenge {
 closed(input, challengeFields);
 need(input.version === 1 && input.audience === ordinaryOriginAudience);
 need(typeof input.challenge_id === "string" &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(input.challenge_id));
 need(typeof input.nonce_b64url === "string");
 bytes(input.nonce_b64url, 32);
 const expires = input.expires_at_ms;
 need(typeof expires === "number" && Number.isSafeInteger(expires) &&
  now < expires && expires <= Math.min(now + 5000, original.expires_at_ms));
 return Object.freeze({ ...input }) as unknown as OrdinaryOriginChallenge;
}

export function ordinaryOriginSigningBytes(
 challenge: OrdinaryOriginChallenge, original: OrdinaryOriginOriginal,
): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([domain, challenge, original])));
}
