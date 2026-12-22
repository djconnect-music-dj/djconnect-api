import {
	verifyAppleAttestationEvidence, type AppleReceiptCertificates, type NativeAppleEvidencePolicy,
} from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
import type { WidgetFirstKeyPolicy } from "./first-key-service";
import { canonical } from "../surface-push/wire";

export interface VerifiedFirstKeyApple { readonly kind: "native_first_key_apple_crypto_only" }
interface OriginalAppleKey {
 readonly key_id_b64: string;
 readonly public_key_spki_b64: string;
 readonly policy_json: string;
 readonly evidence_expires_at_ms: number;
 readonly status_expires_at_ms: number;
 readonly receipt_certificates: AppleReceiptCertificates;
 readonly counter: 0;
}
const originals = new WeakMap<VerifiedFirstKeyApple, {key: Readonly<OriginalAppleKey>; transcript: Uint8Array; deadline: number}>();

/** Read only the exact signed coordinates of a privately minted handle.
 * It is still one-use for the owning enrollment transaction. */
export function readVerifiedFirstKeyApplePolicy(value:unknown) {
 if(value===null||typeof value!=="object")return null;
 const original=originals.get(value as VerifiedFirstKeyApple);
 if(!original||Date.now()>=Math.min(original.deadline,original.key.evidence_expires_at_ms,original.key.status_expires_at_ms))return null;
 return JSON.parse(original.key.policy_json) as {bundle_version:string;verified_app_attest_environment?:string;mac_cdhash_sha256?:string};
}

/** Only the actual verifier continuation below can produce this one-use input.
 * It is native key DATA, not a role grant, SDK admission or enrolled ACK. */
export function consumeFirstKeyApple(value: unknown, transcript: Uint8Array, keyId: string): Readonly<OriginalAppleKey> | null {
 if (value === null || typeof value !== "object") return null;
 const original = originals.get(value as VerifiedFirstKeyApple);
 originals.delete(value as VerifiedFirstKeyApple);
 if (!original || Date.now() >= Math.min(original.deadline, original.key.evidence_expires_at_ms,
  original.key.status_expires_at_ms) || original.key.key_id_b64 !== keyId ||
  transcript.length !== original.transcript.length || !transcript.every((byte, i) => byte === original.transcript[i])) return null;
 return original.key;
}

/** The policy is supplied by the trusted server composition for one signed app. */
export function createWidgetFirstKeyAppleVerifier(
	policy: Readonly<NativeAppleEvidencePolicy>,
	restoration?: Readonly<{originalChallengeExpiry: number}>,
	recordProjectMacRealm = false,
    resolveProjectMacBuild?: (measurement:string,signal:AbortSignal)=>Promise<string>,
): WidgetFirstKeyPolicy["verifyApple"] {
	const selected = Object.freeze({
		...policy,
		allowed_launch_validation_categories_b64: policy.allowed_launch_validation_categories_b64 &&
			Object.freeze([...policy.allowed_launch_validation_categories_b64]),
	});
	return async (attestation, keyId, transcript, expiresAt, signal) => {
		if (recordProjectMacRealm && (selected.app_identifier !== "ZEML4LPXH4.dev.djconnect.mac" ||
			selected.app_attest_environment !== "production" || selected.launch_validation_category_b64 !== "AwAAAA==")) return false;
		const remaining = expiresAt - Date.now();
		if (remaining <= 0 || signal.aborted) return false;
		const deadline = AbortSignal.any([signal, AbortSignal.timeout(remaining)]);
		const window = new RequestWindow(Date.now, deadline);
		try {
			// The existing verifier hashes the raw transcript for App Attest.
			const evidence = recordProjectMacRealm && resolveProjectMacBuild
                ? await verifyAppleAttestationEvidence(attestation, transcript, keyId, selected, window, fetch,
                    restoration?.originalChallengeExpiry, resolveProjectMacBuild)
                : await verifyAppleAttestationEvidence(attestation, transcript, keyId, selected, window, fetch,
                    restoration?.originalChallengeExpiry);
            if (!evidence || !Number.isSafeInteger(evidence.expires) || !Number.isSafeInteger(evidence.statusExpiresAt) ||
                Date.now() >= Math.min(expiresAt, evidence.expires, evidence.statusExpiresAt) || deadline.aborted) return false;
            const result = Object.freeze({kind: "native_first_key_apple_crypto_only" as const});
            originals.set(result, {transcript: Uint8Array.from(transcript), deadline: expiresAt,
                key: Object.freeze({key_id_b64: keyId, public_key_spki_b64: evidence.public_key_spki_b64,
                    policy_json: canonical({profile: "host_wake_apple_assertion_properties_v2",
                        app_identifier: selected.app_identifier, bundle_version: evidence.bundle_version,
                        launch_validation_category_b64: evidence.launch_validation_category_b64,
                        ...(evidence.mac_cdhash_sha256?{mac_cdhash_sha256:evidence.mac_cdhash_sha256}:{}),
                        ...(recordProjectMacRealm?{verified_app_attest_environment:"production"}:{})}),
                    evidence_expires_at_ms: evidence.expires, status_expires_at_ms: evidence.statusExpiresAt,
                    receipt_certificates: evidence.receiptCertificates,
                    counter: 0 as const})});
            return result;
		} finally {
			window.close();
		}
	};
}
