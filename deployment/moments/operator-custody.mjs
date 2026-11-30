import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { isAbsolute } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { privateDirectory, readPrivate, writePrivate } from "../../qualification/rendezvous/local-native-files.mjs";
import { enrollmentTranscript, prepareEnrollment } from "./prepare-producer-enrollment.mjs";

const checkout = fileURLToPath(new URL("../../", import.meta.url));
const keyFile = "moment-operator-key.json";
const intentFile = "enrollment-intent.json";
const proposalFile = "enrollment-proposal.json";
const pubFields = { core: "core_public_spki", callback: "callback_public_spki" };
const digest = bytes => createHash("sha256").update(bytes).digest("hex");
const encode = value => Buffer.from(JSON.stringify(value));

function requireValue(ok) {
	if (!ok) throw new Error("Moment custody operation rejected");
}

async function store(path, role) {
	requireValue(Object.hasOwn(pubFields, role) && typeof path === "string" && isAbsolute(path));
	return privateDirectory(path, checkout);
}

function describeKey(role, key) {
	const publicBytes = createPublicKey(key).export({ type: "spki", format: "der" });
	return { role, public_spki: publicBytes.toString("base64url"), fingerprint_sha256: digest(publicBytes) };
}

export async function createCustodyKey(path, role) {
	const dir = await store(path, role);
	const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
	const privateBytes = privateKey.export({ type: "pkcs8", format: "der" });
	await writePrivate(dir, keyFile, encode({ role, key: privateBytes.toString("base64url") }));
	return describeKey(role, privateKey);
}

async function readKey(dir, role, intent) {
	const value = JSON.parse(await readPrivate(dir, keyFile, 512));
	requireValue(value && Object.keys(value).length === 2 && value.role === role &&
		typeof value.key === "string" && /^[A-Za-z0-9_-]{1,256}$/.test(value.key));
	const bytes = Buffer.from(value.key, "base64url");
	const key = createPrivateKey({ key: bytes, type: "pkcs8", format: "der" });
	requireValue(key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1" &&
		describeKey(role, key).public_spki === intent[pubFields[role]]);
	return { key, bytes };
}

export async function proveCustody(path, role, approvedDigest) {
	const dir = await store(path, role);
	const intent = JSON.parse(await readPrivate(dir, intentFile, 4096));
	const transcript = enrollmentTranscript(intent);
	requireValue(digest(transcript) === approvedDigest && intent.expires_at_ms > Date.now());
	const { key } = await readKey(dir, role, intent);
	const proof = sign("sha256", transcript, { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
	return { role, approved_digest: approvedDigest, proof };
}

export async function prepareAssignment(path, role, approvedDigest) {
	const dir = await store(path, role);
	const proposal = JSON.parse(await readPrivate(dir, proposalFile, 8192));
	prepareEnrollment(proposal, approvedDigest);
	const { intent } = proposal;
	const { bytes } = await readKey(dir, role, intent);

	if (role === "core") {
		const fingerprint = (await readPrivate(dir, "core-credential-fingerprint", 65)).toString("ascii").trimEnd();
		requireValue(/^[a-f0-9]{64}$/.test(fingerprint));
		const producer = {
			entry_id: intent.entry_id,
			installation: intent.installation,
			api_origin: intent.api_origin,
			audience: intent.audience,
			generation: intent.generation,
			expires_at_ms: intent.expires_at_ms,
			credential_fingerprint: fingerprint,
			callback_public_spki_b64: Buffer.from(intent.callback_public_spki, "base64url").toString("base64"),
			core_signing_key_der_b64: bytes.toString("base64"),
		};
		await writePrivate(dir, "ha-producers.json", encode({ purpose: "app-moment-core-producers-v1", producers: [producer] }));
		return { role, prepared_file: "ha-producers.json" };
	}

	const signer = {
		key_id: intent.callback_signer_id,
		installation: intent.installation,
		origin: intent.callback_origin,
		generation: intent.generation,
		expires_at_ms: intent.expires_at_ms,
		private_key_pkcs8: bytes.toString("base64url"),
	};
	await writePrivate(dir, "wrangler-secrets.json", encode({ MOMENT_CALLBACK_SIGNING_ASSIGNMENTS: JSON.stringify([signer]) }));
	return { role, prepared_file: "wrangler-secrets.json" };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		const [operation, role, path, approvedDigest] = process.argv.slice(2);
		const run = Object.hasOwn({ create: true, prove: true, prepare: true }, operation) &&
			{ create: createCustodyKey, prove: proveCustody, prepare: prepareAssignment }[operation];
		requireValue(run && (operation === "create" ? process.argv.length === 5 : process.argv.length === 6));
		process.stdout.write(JSON.stringify(await run(path, role, approvedDigest)) + "\n");
	} catch {
		process.stderr.write("Moment custody preparation rejected. No production service operation ran.\n");
		process.exitCode = 1;
	}
}
