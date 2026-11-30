import { createPrivateKey, createPublicKey } from "node:crypto";
import { writeFileSync } from "node:fs";
import { prepareEnrollment } from "./prepare-producer-enrollment.mjs";

// Inputs arrive only from the approved GitHub environment. Output remains in
// the protected runner and is consumed by Wrangler's signer-only secret upload.
try {
	const [source, archiveDigest, approvedDigest, output] = process.argv.slice(2);
	const proposal = JSON.parse(process.env.MOMENT_PRIVATE_APPROVED_PROPOSAL);
	const prepared = prepareEnrollment(proposal, approvedDigest);
	if (prepared.source_sha !== source || prepared.artifact_sha256 !== archiveDigest) throw Error();
	const assignments = JSON.parse(process.env.MOMENT_CALLBACK_SIGNING_ASSIGNMENTS);
	if (!Array.isArray(assignments) || assignments.length !== 1) throw Error();
	const [signer] = assignments;
	const intent = proposal.intent;
	if (!signer || Object.keys(signer).length !== 6 || signer.key_id !== intent.callback_signer_id ||
		signer.installation !== intent.installation || signer.origin !== intent.callback_origin ||
		signer.generation !== intent.generation || signer.expires_at_ms !== intent.expires_at_ms ||
		typeof signer.private_key_pkcs8 !== "string" || !/^[A-Za-z0-9_-]{1,256}$/.test(signer.private_key_pkcs8)) throw Error();
	const keyBytes = Buffer.from(signer.private_key_pkcs8, "base64url");
	const key = createPrivateKey({ key: keyBytes, type: "pkcs8", format: "der" });
	const publicSPKI = createPublicKey(key).export({ type: "spki", format: "der" }).toString("base64url");
	if (keyBytes.toString("base64url") !== signer.private_key_pkcs8 || publicSPKI !== intent.callback_public_spki) throw Error();
	const secret = { MOMENT_CALLBACK_SIGNING_ASSIGNMENTS: JSON.stringify(assignments) };
	writeFileSync(output, JSON.stringify(secret), { flag: "wx", mode: 0o600 });
} catch {
	process.stderr.write("Protected private signer input rejected. No Worker operation ran.\n");
	process.exitCode = 1;
}
