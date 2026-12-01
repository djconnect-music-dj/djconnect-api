import { createHash, createPublicKey, verify } from "node:crypto";
import { enrollmentTranscript, prepareEnrollment } from "./prepare-producer-enrollment.mjs";

const rotationDomain = "DJC-APP-MOMENT-PRODUCER-ORIGIN-ROTATION-V1\0";
const newOrigin = "https://ha-dev.djconnect.dev";
const digestPattern = /^[a-f0-9]{64}$/;
const digest = value => createHash("sha256").update(value).digest("hex");

const rotate = `
UPDATE app_moment_producers AS p
SET callback_origin=?, generation=?
WHERE p.audience=? AND p.generation=? AND p.expires_at_ms=? AND p.core_public_spki=?
 AND p.callback_origin=? AND p.callback_signer_id=? AND p.credential_id=? AND p.installation=?
 AND p.withdrawn=0 AND p.expires_at_ms>CAST(unixepoch('subsec')*1000 AS INTEGER)
 AND EXISTS (SELECT 1 FROM install_tokens AS t
   WHERE t.id=p.credential_id AND t.ha_install_id=p.installation AND t.disabled=0)
 AND NOT EXISTS (SELECT 1 FROM app_moment_producers AS other
   WHERE other.installation=p.installation AND other.credential_id<>p.credential_id
     AND other.generation>=? AND other.withdrawn=0)
RETURNING 1 AS enrolled`.trim();

function requireValue(ok) {
	if (!ok) throw new Error("Moment origin rotation rejected");
}

function exact(value, fields) {
	requireValue(value !== null && typeof value === "object" && !Array.isArray(value)
		&& Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field)));
}

export function originRotationTranscript(previous, next) {
	const previousDigest = digest(enrollmentTranscript(previous));
	const nextDigest = digest(enrollmentTranscript(next));
	requireValue(next.callback_origin === newOrigin && previous.callback_origin !== next.callback_origin
		&& Number.isSafeInteger(previous.generation + 1) && next.generation === previous.generation + 1);
	for (const field of Object.keys(previous)) {
		if (field !== "callback_origin" && field !== "generation") requireValue(previous[field] === next[field]);
	}
	return Buffer.from(rotationDomain + JSON.stringify({ previous_sha256: previousDigest, next_sha256: nextDigest }));
}

function proof(value, publicSPKI, transcript) {
	requireValue(typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value));
	const signature = Buffer.from(value, "base64url");
	requireValue(signature.length === 64 && signature.toString("base64url") === value);
	const key = createPublicKey({ key: Buffer.from(publicSPKI, "base64url"), type: "spki", format: "der" });
	return verify("sha256", transcript, { key, dsaEncoding: "ieee-p1363" }, signature);
}

export function authorizeOriginRotationCore(request, approvedDigest, approvedPredecessorDigest, now = Date.now()) {
	exact(request, ["previous", "intent", "core_proof"]);
	const previousPrepared = prepareEnrollment(request.previous, approvedPredecessorDigest, now);
	const previous = request.previous.intent;
	const next = request.intent;
	const transcript = originRotationTranscript(previous, next);
	requireValue(digestPattern.test(approvedDigest) && digest(transcript) === approvedDigest
		&& proof(request.core_proof, next.core_public_spki, transcript));
	return { previousPrepared, transcript };
}

export function prepareOriginRotation(proposal, approvedDigest, approvedPredecessorDigest, now = Date.now()) {
	exact(proposal, ["previous", "intent", "core_proof", "callback_proof"]);
	const { callback_proof, ...request } = proposal;
	const { previousPrepared, transcript } = authorizeOriginRotationCore(request, approvedDigest, approvedPredecessorDigest, now);
	const next = request.intent;
	requireValue(proof(callback_proof, next.callback_public_spki, transcript));
	const nextReadback = previousPrepared.params.slice(0, 8);
	nextReadback[1] = next.generation;
	nextReadback[4] = next.callback_origin;
	return {
		source_sha: next.source_sha, artifact_sha256: next.artifact_sha256,
		sql: rotate,
		params: [next.callback_origin, next.generation, ...previousPrepared.params.slice(0, 8), next.generation],
		readback_params: nextReadback,
	};
}
