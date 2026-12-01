import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { authorizeOriginRotationCore, prepareOriginRotation } from "./prepare-producer-origin-rotation.mjs";

function requireValue(ok) {
	if (!ok) throw new Error("Moment origin rotation signer rejected");
}

export function stageOriginRotationSigner(request, approval, roleKey, now = Date.now()) {
	const { transcript } = authorizeOriginRotationCore(request, approval.transcript_sha256, approval.predecessor_transcript_sha256, now);
	requireValue(approval.state === "APPROVED" && Number.isSafeInteger(approval.expires_at_ms)
		&& approval.expires_at_ms > now && approval.expires_at_ms <= request.intent.expires_at_ms);
	requireValue(roleKey?.role === "callback" && Object.keys(roleKey).length === 2
		&& typeof roleKey.key === "string" && /^[A-Za-z0-9_-]{1,256}$/.test(roleKey.key));
	const keyBytes = Buffer.from(roleKey.key, "base64url");
	const key = createPrivateKey({ key: keyBytes, type: "pkcs8", format: "der" });
	const publicSPKI = createPublicKey(key).export({ type: "spki", format: "der" }).toString("base64url");
	requireValue(keyBytes.toString("base64url") === roleKey.key && publicSPKI === request.intent.callback_public_spki);
	const callback_proof = sign("sha256", transcript, { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
	const proposal = { ...request, callback_proof };
	prepareOriginRotation(proposal, approval.transcript_sha256, approval.predecessor_transcript_sha256, now);
	const assignments = [request.previous.intent, request.intent].map(intent => ({
		key_id: intent.callback_signer_id, installation: intent.installation,
		origin: intent.callback_origin, generation: intent.generation,
		expires_at_ms: intent.expires_at_ms, private_key_pkcs8: roleKey.key,
	}));
	return { proposal, secret: { MOMENT_CALLBACK_SIGNING_ASSIGNMENTS: JSON.stringify(assignments) } };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		const [approvalJSON, proposalPath, secretPath] = process.argv.slice(2);
		requireValue(process.argv.length === 5 && isAbsolute(proposalPath) && isAbsolute(secretPath));
		const previous = process.env.MOMENT_PRIVATE_APPROVED_PROPOSAL ?? "";
		const next = process.env.MOMENT_ORIGIN_ROTATION_REQUEST ?? "";
		const key = process.env.MOMENT_CALLBACK_OPERATOR_KEY ?? "";
		requireValue(previous.length <= 8192 && next.length <= 4096 && key.length <= 512);
		const request = JSON.parse(next);
		requireValue(request && Object.keys(request).length === 2 && Object.hasOwn(request, "core_proof") && Object.hasOwn(request, "intent"));
		const { proposal, secret } = stageOriginRotationSigner({ ...request, previous: JSON.parse(previous) }, JSON.parse(approvalJSON), JSON.parse(key));
		writeFileSync(proposalPath, JSON.stringify(proposal), { flag: "wx", mode: 0o600 });
		writeFileSync(secretPath, JSON.stringify(secret), { flag: "wx", mode: 0o600 });
	} catch {
		process.stderr.write("Protected Moment origin rotation signer preparation failed. No Worker operation ran.\n");
		process.exitCode = 1;
	}
}
