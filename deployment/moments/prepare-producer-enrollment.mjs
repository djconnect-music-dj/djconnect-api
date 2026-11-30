import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";

const fields = [
	"api_origin", "artifact_sha256", "audience", "callback_origin", "callback_public_spki",
	"callback_signer_id", "core_public_spki", "credential_id", "entry_id",
	"expires_at_ms", "generation", "installation", "schema", "source_sha",
];
const digestPattern = /^[a-f0-9]{64}$/;
const identifier = /^[A-Za-z0-9_-]{1,128}$/;
const callbackPattern = /^https:\/\/(?=[a-z0-9.-]*[a-z])[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const insert = `
INSERT INTO app_moment_producers
 (installation, credential_id, audience, generation, expires_at_ms,
  core_public_spki, callback_origin, callback_signer_id)
SELECT t.ha_install_id,t.id,?,?,?,?,?,?
FROM install_tokens t
WHERE t.id=? AND t.ha_install_id=? AND t.disabled=0
 AND ?>CAST(unixepoch('subsec')*1000 AS INTEGER)
 AND NOT EXISTS (
  SELECT 1 FROM app_moment_producers p
  WHERE p.installation=t.ha_install_id
    AND (p.credential_id=t.id OR (p.generation=? AND p.withdrawn=0))
 )
RETURNING 1 AS enrolled`.trim();

function requireValue(value) {
	if (!value) throw new Error("Moment enrollment proposal rejected");
}

function exact(value, keys) {
	requireValue(value !== null && typeof value === "object" && !Array.isArray(value)
		&& Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
}

function base64url(value) {
	requireValue(typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value));
	const bytes = Buffer.from(value, "base64url");
	requireValue(bytes.toString("base64url") === value);
	return bytes;
}

function key(value) {
	const bytes = base64url(value);
	requireValue(bytes.length === 91);
	const publicKey = createPublicKey({ key: bytes, format: "der", type: "spki" });
	requireValue(publicKey.asymmetricKeyType === "ec" && publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1");
	requireValue(publicKey.export({ format: "der", type: "spki" }).equals(bytes));
	return publicKey;
}

export function enrollmentTranscript(intent) {
	exact(intent, fields);
	const {
		api_origin, artifact_sha256, audience, callback_origin, callback_public_spki,
		callback_signer_id, core_public_spki, credential_id, entry_id,
		expires_at_ms, generation, installation, schema, source_sha,
	} = intent;
	requireValue(schema === 1 && api_origin === "https://api.djconnect.dev"
		&& typeof source_sha === "string" && /^[a-f0-9]{40}$/.test(source_sha)
		&& typeof artifact_sha256 === "string" && digestPattern.test(artifact_sha256)
		&& [credential_id, installation, callback_signer_id].every(x => typeof x === "string" && identifier.test(x))
		&& typeof entry_id === "string" && /^[A-Za-z0-9_-]{1,160}$/.test(entry_id)
		&& typeof audience === "string" && /^[!-~]{1,160}$/.test(audience)
		&& typeof callback_origin === "string" && callbackPattern.test(callback_origin)
		&& new URL(callback_origin).origin === callback_origin && callback_origin !== api_origin
		&& Number.isSafeInteger(generation) && generation > 0
		&& Number.isSafeInteger(expires_at_ms) && expires_at_ms > 0
		&& core_public_spki !== callback_public_spki);
	key(core_public_spki);
	key(callback_public_spki);
	return Buffer.from("DJC-APP-MOMENT-PRODUCER-ENROLLMENT-PREPARATION-V1\0"
		+ JSON.stringify(Object.fromEntries(fields.map(name => [name, intent[name]]))));
}

export function prepareEnrollment(proposal, approvedDigest, now = Date.now()) {
	exact(proposal, ["intent", "core_proof", "callback_proof"]);
	const { intent, core_proof, callback_proof } = proposal;
	const transcript = enrollmentTranscript(intent);
	requireValue(typeof approvedDigest === "string" && digestPattern.test(approvedDigest)
		&& sha256(transcript) === approvedDigest && intent.expires_at_ms > now);
	const coreProof = base64url(core_proof);
	const callbackProof = base64url(callback_proof);
	requireValue(coreProof.length === 64 && callbackProof.length === 64
		&& verify("sha256", transcript, { key: key(intent.core_public_spki), dsaEncoding: "ieee-p1363" }, coreProof)
		&& verify("sha256", transcript, { key: key(intent.callback_public_spki), dsaEncoding: "ieee-p1363" }, callbackProof));

	return {
		schema: 1,
		kind: "private_moment_producer_insert_prepared",
		approval_sha256: approvedDigest,
		source_sha: intent.source_sha,
		artifact_sha256: intent.artifact_sha256,
		sql: insert,
		params: [intent.audience, intent.generation, intent.expires_at_ms, intent.core_public_spki,
			intent.callback_origin, intent.callback_signer_id, intent.credential_id, intent.installation,
			intent.expires_at_ms, intent.generation],
	};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		const [proposalPath, approvedDigest, outputPath] = process.argv.slice(2);
		requireValue(process.argv.length === 5 && isAbsolute(proposalPath) && isAbsolute(outputPath));
		const proposal = readFileSync(proposalPath);
		requireValue(proposal.length <= 8192);
		const prepared = prepareEnrollment(JSON.parse(proposal), approvedDigest);
		writeFileSync(outputPath, JSON.stringify(prepared, null, 2) + "\n", { flag: "wx", mode: 0o600 });
	} catch {
		process.stderr.write("Moment enrollment preparation failed. No database operation ran.\n");
		process.exitCode = 1;
	}
}
