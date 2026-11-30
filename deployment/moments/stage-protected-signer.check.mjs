import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { enrollmentTranscript } from "./prepare-producer-enrollment.mjs";

test("stages only a signer secret matching both proofs and the exact release", () => {
	const directory = mkdtempSync(join(tmpdir(), "private-signer-fixture-"));
	try {
		const coreKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
		const signerKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
		const spki = pair => pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url");
		const privateMaterial = pair => pair.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64url");
		const intent = {
			schema: 1, source_sha: "a".repeat(40), artifact_sha256: "b".repeat(64),
			api_origin: "https://api.djconnect.dev", callback_origin: "https://example.ngrok-free.dev",
			callback_signer_id: "fixture-signer", installation: "fixture-installation", credential_id: "fixture-credential",
			entry_id: "fixture-entry", generation: 1, expires_at_ms: Date.now() + 60_000, audience: "fixture-audience",
			core_public_spki: spki(coreKey), callback_public_spki: spki(signerKey),
		};
		const transcript = enrollmentTranscript(intent);
		const proof = pair => sign("sha256", transcript, { key: pair.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
		const approval = createHash("sha256").update(transcript).digest("hex");
		const proposal = { intent, core_proof: proof(coreKey), callback_proof: proof(signerKey) };
		const signer = { key_id: intent.callback_signer_id, installation: intent.installation, origin: intent.callback_origin,
			generation: intent.generation, expires_at_ms: intent.expires_at_ms, private_key_pkcs8: privateMaterial(signerKey) };
		const path = join(directory, "release-signer.json");
		const run = (assignment, digest = intent.artifact_sha256) => spawnSync(process.execPath, [
			fileURLToPath(new URL("./stage-protected-signer.mjs", import.meta.url)), intent.source_sha, digest, approval, path,
		], {
			encoding: "utf8",
			env: { ...process.env, MOMENT_PRIVATE_APPROVED_PROPOSAL: JSON.stringify(proposal),
				MOMENT_CALLBACK_SIGNING_ASSIGNMENTS: JSON.stringify(assignment) },
		});
		for (const result of [
			run([signer], "e".repeat(64)),
			run([{ ...signer, generation: 2 }]),
			run([{ ...signer, private_key_pkcs8: privateMaterial(coreKey) }]),
			run([signer, signer]),
		]) {
			assert.equal(result.status, 1);
			assert.equal(result.stdout, "");
			assert.ok(!result.stderr.includes(signer.private_key_pkcs8));
			assert.equal(existsSync(path), false);
		}
		assert.equal(run([signer]).status, 0);
		assert.equal(statSync(path).mode & 0o777, 0o600);
		const single = JSON.parse(readFileSync(path, "utf8"));
		assert.deepEqual(Object.keys(single), ["MOMENT_CALLBACK_SIGNING_ASSIGNMENTS"]);
		assert.deepEqual(JSON.parse(single.MOMENT_CALLBACK_SIGNING_ASSIGNMENTS), [signer]);
		assert.equal(run([signer]).status, 1);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});
