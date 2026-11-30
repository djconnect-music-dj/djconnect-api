import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { enrollmentTranscript, prepareEnrollment } from "./prepare-producer-enrollment.mjs";

function fixture(overrides = {}) {
	const core = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
	const callback = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
	const publicSPKI = pair => pair.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
	const intent = {
		schema: 1, source_sha: "a".repeat(40), artifact_sha256: "b".repeat(64),
		api_origin: "https://api.djconnect.dev", callback_origin: "https://example.ngrok-free.dev",
		callback_signer_id: "fixture-signer", installation: "fixture-installation", credential_id: "fixture-credential",
		entry_id: "fixture-entry", generation: 2, expires_at_ms: Date.now() + 60_000, audience: "fixture-audience",
		core_public_spki: publicSPKI(core), callback_public_spki: publicSPKI(callback), ...overrides,
	};
	const transcript = enrollmentTranscript(intent);
	const proof = pair => sign("sha256", transcript, { key: pair.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
	return {
		proposal: { intent, core_proof: proof(core), callback_proof: proof(callback) },
		approval: createHash("sha256").update(transcript).digest("hex"),
	};
}

test("both distinct keys prove possession for the externally approved exact artifact and scope", () => {
	const { proposal, approval } = fixture();
	const plan = prepareEnrollment(proposal, approval);
	assert.equal(plan.source_sha, proposal.intent.source_sha);
	assert.equal(plan.artifact_sha256, proposal.intent.artifact_sha256);
	assert.equal(plan.params[6], proposal.intent.credential_id);
	assert.equal(plan.params[7], proposal.intent.installation);
	assert.throws(() => prepareEnrollment(proposal, "d".repeat(64)), /rejected/);
	assert.throws(() => prepareEnrollment({ ...proposal, callback_proof: proposal.core_proof }, approval), /rejected/);
	assert.throws(() => prepareEnrollment(proposal, approval, proposal.intent.expires_at_ms), /rejected/);
	assert.throws(() => enrollmentTranscript({ ...proposal.intent, callback_public_spki: proposal.intent.core_public_spki }), /rejected/);
	assert.throws(() => enrollmentTranscript({ ...proposal.intent, callback_origin: "https://example.net:8443" }), /rejected/);
	assert.throws(() => enrollmentTranscript({ ...proposal.intent, unexpected_value: true }), /rejected/);
});

test("single insert binds the active installation and refuses replay, wrong owner, and disabled or expired records", () => {
	const db = new DatabaseSync(":memory:");
	try {
		for (const migration of ["0002_install_tokens.sql", "0022_app_moment_producers.sql"]) {
			db.exec(readFileSync(new URL("../../migrations/" + migration, import.meta.url), "utf8"));
		}
		const record = db.prepare("INSERT INTO install_tokens (id,ha_install_id,token_hash,token_prefix,disabled) VALUES (?,?,?,?,?)");
		const { proposal, approval } = fixture();
		const plan = prepareEnrollment(proposal, approval);
		const { credential_id: id, installation } = proposal.intent;
		const attempt = params => db.prepare(plan.sql).all(...params).length;
		assert.equal(attempt(plan.params), 0);
		record.run(id, installation, "fixture-hash", "fixture-prefix", 1);
		assert.equal(attempt(plan.params), 0);
		db.prepare("UPDATE install_tokens SET disabled=0 WHERE id=?").run(id);
		assert.equal(attempt(plan.params.with(7, "another-installation")), 0);
		assert.equal(attempt(plan.params.with(8, 0)), 0);
		assert.equal(attempt(plan.params), 1);
		assert.equal(attempt(plan.params), 0);
		const second = fixture({ credential_id: "second-credential" });
		record.run("second-credential", installation, "second-hash", "fixture-prefix", 0);
		const duplicateGeneration = prepareEnrollment(second.proposal, second.approval);
		assert.equal(attempt(duplicateGeneration.params), 0);
		assert.equal(db.prepare("SELECT count(*) AS n FROM app_moment_producers").get().n, 1);
	} finally {
		db.close();
	}
});
