import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createCustodyKey, prepareAssignment, proveCustody } from "./operator-custody.mjs";
import { enrollmentTranscript } from "./prepare-producer-enrollment.mjs";

test("independent role stores export only public proofs and prepare matching private formats", async () => {
	const root = await mkdtemp(join(tmpdir(), "djc-moment-custody-"));
	try {
		const paths = { core: join(root, "core"), callback: join(root, "callback") };
		await Promise.all(Object.values(paths).map(path => mkdir(path, { mode: 0o700 })));
		const core = await createCustodyKey(paths.core, "core");
		const callback = await createCustodyKey(paths.callback, "callback");
		assert.notEqual(core.public_spki, callback.public_spki);
		assert.deepEqual(Object.keys(core).sort(), ["fingerprint_sha256", "public_spki", "role"]);
		await assert.rejects(createCustodyKey(paths.core, "callback"));
		const alias = join(root, "alias");
		await symlink(paths.core, alias);
		await assert.rejects(createCustodyKey(alias, "core"));

		const intent = {
			schema: 1, source_sha: "a".repeat(40), artifact_sha256: "b".repeat(64),
			api_origin: "https://api.djconnect.dev", callback_origin: "https://example.ngrok-free.dev",
			callback_signer_id: "fixture-signer", installation: "fixture-installation", credential_id: "fixture-credential",
			entry_id: "fixture-entry", generation: 1, expires_at_ms: Date.now() + 60_000, audience: "fixture-audience",
			core_public_spki: core.public_spki, callback_public_spki: callback.public_spki,
		};
		const approval = createHash("sha256").update(enrollmentTranscript(intent)).digest("hex");
		const place = (path, leaf, data) => writeFile(join(path, leaf), JSON.stringify(data), { mode: 0o600 });
		await Promise.all(Object.values(paths).map(path => place(path, "enrollment-intent.json", intent)));
		await assert.rejects(proveCustody(paths.core, "callback", approval));
		await assert.rejects(proveCustody(paths.core, "core", "f".repeat(64)));
		const coreProof = await proveCustody(paths.core, "core", approval);
		const callbackProof = await proveCustody(paths.callback, "callback", approval);
		const proposal = { intent, core_proof: coreProof.proof, callback_proof: callbackProof.proof };
		await Promise.all(Object.values(paths).map(path => place(path, "enrollment-proposal.json", proposal)));
		await writeFile(join(paths.core, "core-credential-fingerprint"), "c".repeat(64), { mode: 0o600 });
		assert.deepEqual(await prepareAssignment(paths.core, "core", approval), { role: "core", prepared_file: "ha-producers.json" });
		assert.deepEqual(await prepareAssignment(paths.callback, "callback", approval), { role: "callback", prepared_file: "wrangler-secrets.json" });

		const parse = async (path, leaf) => JSON.parse(await readFile(join(path, leaf)));
		const coreAssignment = await parse(paths.core, "ha-producers.json");
		const signer = JSON.parse((await parse(paths.callback, "wrangler-secrets.json")).MOMENT_CALLBACK_SIGNING_ASSIGNMENTS)[0];
		assert.equal(coreAssignment.producers[0].callback_public_spki_b64, Buffer.from(callback.public_spki, "base64url").toString("base64"));
		assert.equal(coreAssignment.producers[0].generation, signer.generation);
		assert.notEqual(Buffer.from(coreAssignment.producers[0].core_signing_key_der_b64, "base64").toString("base64url"), signer.private_key_pkcs8);
		assert.deepEqual(Object.keys(signer).sort(), ["expires_at_ms", "generation", "installation", "key_id", "origin", "private_key_pkcs8"]);
		assert.equal((await stat(join(paths.core, "ha-producers.json"))).mode & 0o777, 0o600);
		assert.equal((await stat(join(paths.callback, "wrangler-secrets.json"))).mode & 0o777, 0o600);
		await assert.rejects(prepareAssignment(paths.callback, "callback", approval));
	} finally {
		await rm(root, { recursive: true, force: true });
	}
});
