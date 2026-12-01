import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import assert from "node:assert/strict";
import test from "node:test";
import { enrollmentTranscript, prepareEnrollment } from "./prepare-producer-enrollment.mjs";
import { originRotationTranscript, prepareOriginRotation } from "./prepare-producer-origin-rotation.mjs";
import { rotateApprovedProducerOrigin } from "./rotate-approved-producer-origin.mjs";
import { stageOriginRotationSigner } from "./stage-protected-origin-rotation-signer.mjs";

const digest = value => createHash("sha256").update(value).digest("hex");
const key = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const publicSPKI = pair => pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url");
const signature = (pair, transcript) => sign("sha256", transcript, {
	key: pair.privateKey, dsaEncoding: "ieee-p1363",
}).toString("base64url");

function fixture() {
	const core = key(), callback = key();
	const base = {
		schema: 1, generation: 1, expires_at_ms: Date.now() + 60_000,
		api_origin: "https://api.djconnect.dev", callback_origin: "https://old.example.net",
		source_sha: "a".repeat(40), artifact_sha256: "b".repeat(64),
		audience: "private-core", entry_id: "paired-entry", installation: "one-installation",
		credential_id: "one-credential", callback_signer_id: "callback-key",
		core_public_spki: publicSPKI(core), callback_public_spki: publicSPKI(callback),
	};
	const previousTranscript = enrollmentTranscript(base);
	const previous = { intent: base, core_proof: signature(core, previousTranscript), callback_proof: signature(callback, previousTranscript) };
	const intent = { ...base, generation: 2, callback_origin: "https://ha-dev.djconnect.dev" };
	const transcript = originRotationTranscript(base, intent);
	const proposal = { previous, intent, core_proof: signature(core, transcript), callback_proof: signature(callback, transcript) };
	return { proposal, approved: digest(transcript), prior: digest(previousTranscript),
		callbackKey: { role: "callback", key: callback.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64url") } };
}

function registry(q) {
	const db = new DatabaseSync(":memory:");
	db.exec("CREATE TABLE install_tokens (id TEXT PRIMARY KEY, ha_install_id TEXT, disabled INTEGER)");
	db.exec(readFileSync(new URL("../../migrations/0022_app_moment_producers.sql", import.meta.url), "utf8"));
	db.prepare("INSERT INTO install_tokens VALUES (?,?,0)").run("one-credential", "one-installation");
	const initial = prepareEnrollment(q.proposal.previous, q.prior);
	assert.equal(db.prepare(initial.sql).get(...initial.params).enrolled, 1);
	return db;
}

test("same real prior proof, genuine successor proofs and one active unchanged row", () => {
	const q = fixture();
	const plan = prepareOriginRotation(q.proposal, q.approved, q.prior);
	const db = registry(q);
	assert.equal(db.prepare(plan.sql).get(...plan.params).enrolled, 1);
	const row = db.prepare("SELECT * FROM app_moment_producers").get();
	assert.equal(row.callback_origin, q.proposal.intent.callback_origin);
	assert.equal(row.generation, 2);
	for (const field of ["credential_id", "installation", "core_public_spki", "expires_at_ms", "audience", "callback_signer_id"]) {
		assert.equal(row[field], q.proposal.previous.intent[field]);
	}
	assert.equal(row.withdrawn, 0);
	assert.equal(db.prepare(plan.sql).get(...plan.params), undefined);
	db.close();
});

test("stale row, revoked credential and successor collision fail before any replacement", () => {
	const q = fixture();
	const plan = prepareOriginRotation(q.proposal, q.approved, q.prior);
	for (const effect of [
		db => db.exec("UPDATE app_moment_producers SET withdrawn=1"),
		db => db.exec("UPDATE app_moment_producers SET expires_at_ms=1"),
		db => db.exec("UPDATE app_moment_producers SET callback_origin='https://changed.example.net'"),
		db => db.exec("UPDATE install_tokens SET disabled=1"),
		db => db.exec("INSERT INTO app_moment_producers SELECT installation,'other-race',audience,2,expires_at_ms,core_public_spki,callback_origin,callback_signer_id,0 FROM app_moment_producers"),
	]) {
		const db = registry(q);
		effect(db);
		assert.equal(db.prepare(plan.sql).get(...plan.params), undefined);
		assert.equal(db.prepare("SELECT generation FROM app_moment_producers WHERE credential_id='one-credential'").get().generation, 1);
		db.close();
	}
});

test("approval, predecessor and both signatures bind exact successor expiry, scope and origin", () => {
	const q = fixture();
	for (const field of ["credential_id", "installation", "entry_id", "callback_signer_id", "audience"]) {
		assert.throws(() => originRotationTranscript(q.proposal.previous.intent, { ...q.proposal.intent, [field]: "different" }));
	}
	assert.throws(() => originRotationTranscript(q.proposal.previous.intent, { ...q.proposal.intent, callback_origin: "https://else.example.com" }));
	assert.throws(() => originRotationTranscript(q.proposal.previous.intent, { ...q.proposal.intent, generation: 3 }));
	assert.throws(() => originRotationTranscript(q.proposal.previous.intent, { ...q.proposal.intent, expires_at_ms: q.proposal.intent.expires_at_ms + 1 }));
	assert.throws(() => prepareOriginRotation(q.proposal, q.prior, q.approved));
	assert.throws(() => prepareOriginRotation(q.proposal, q.approved, "f".repeat(64)));
	assert.throws(() => prepareOriginRotation({ ...q.proposal, callback_proof: q.proposal.core_proof }, q.approved, q.prior));
	assert.throws(() => prepareOriginRotation(q.proposal, q.approved, q.prior, q.proposal.intent.expires_at_ms));
});

function operational(q) {
	const approval = { state: "APPROVED", transcript_sha256: q.approved,
		predecessor_transcript_sha256: q.prior, expires_at_ms: q.proposal.intent.expires_at_ms };
	const { callback_proof, ...request } = q.proposal;
	const stage = stageOriginRotationSigner(request, approval, q.callbackKey);
	const source = { repository: "djconnect-music-dj/djconnect-api", sha: q.proposal.intent.source_sha,
		artifact_sha256: q.proposal.intent.artifact_sha256, artifact_id: "1234", artifact_workflow_run: "5678" };
	const provider = { account_id: "c".repeat(32), database_id: "a1111111-b222-c333-d444-e55555555555",
		previous_signer_version: "a1111111-b222-c333-d444-e55555555556", authority_version: "a1111111-b222-c333-d444-e55555555557" };
	const approvedCoreSha = "d".repeat(40), workflowRun = "123456";
	const signerReceipt = { schema_version: 1, kind: "private_moment_callback_rotation_staged", worker: "djconnect-moment-callback-signer",
		core_manifest_sha: approvedCoreSha, workflow_run: workflowRun, artifact_sha256: source.artifact_sha256,
		previous_signer_version: provider.previous_signer_version, authority_version: provider.authority_version,
		active_signer_version: "a1111111-b222-c333-d444-e55555555558", transcript_sha256: q.approved, callback_proof: stage.proposal.callback_proof };
	const authorityConfig = { name: "djconnect-moment-core-authority", workers_dev: false,
		d1_databases: [{ binding: "DB", database_name: "djconnect_api", database_id: provider.database_id }] };
	return { stage, request, approval, args: { manifest: { schema_version: 1,
		kind: "djconnect_private_moment_callback_origin_rotation", approval, source, provider },
		signerReceipt, proposal: stage.proposal, authorityConfig, approvedCoreSha, workflowRun, token: "fake-scoped-d1-credential" } };
}

test("protected signer retains original scope and stages only its independently approved successor", () => {
	const q = fixture();
	const { stage, request, approval } = operational(q);
	const assignments = JSON.parse(stage.secret.MOMENT_CALLBACK_SIGNING_ASSIGNMENTS);
	assert.equal(assignments.length, 2);
	assert.deepEqual(assignments.map(x => [x.generation, x.origin]), [
		[1, q.proposal.previous.intent.callback_origin], [2, q.proposal.intent.callback_origin],
	]);
	assert.equal(assignments[0].private_key_pkcs8, assignments[1].private_key_pkcs8);
	assert.throws(() => stageOriginRotationSigner(request, { ...approval, state: "PENDING" }, q.callbackKey));
	assert.throws(() => stageOriginRotationSigner(request, approval, fixture().callbackKey));
	assert.throws(() => stageOriginRotationSigner({ ...request, core_proof: q.proposal.callback_proof }, approval, q.callbackKey));
});

test("protected registry applies two exact bounded queries after independently verified signer receipt", async () => {
	const q = fixture();
	const { args } = operational(q);
	const db = registry(q);
	let calls = 0;
	const fetcher = async (url, input) => {
		assert.equal(input.redirect, "error");
		assert.equal(url, `https://api.cloudflare.com/client/v4/accounts/${args.manifest.provider.account_id}/d1/database/${args.manifest.provider.database_id}/query`);
		const { sql, params } = JSON.parse(input.body);
		if (calls++ === 0) {
			assert.match(sql, /^UPDATE app_moment_producers/);
		} else {
			assert.match(sql, /^SELECT 1 AS enrolled/);
		}
		const results = db.prepare(sql).all(...params);
		return Response.json({ success: true, result: [{ success: true, results }] });
	};
	for (const signerReceipt of [
		{ ...args.signerReceipt, active_signer_version: args.signerReceipt.previous_signer_version },
		{ ...args.signerReceipt, core_manifest_sha: "e".repeat(40) },
		{ ...args.signerReceipt, callback_proof: q.proposal.core_proof },
		{ ...args.signerReceipt, authority_version: args.signerReceipt.previous_signer_version },
	]) {
		await assert.rejects(rotateApprovedProducerOrigin({ ...args, signerReceipt, fetcher }), error => error.stage === "signer_receipt");
	}
	assert.equal(calls, 0);
	const receipt = await rotateApprovedProducerOrigin({ ...args, fetcher });
	assert.equal(calls, 2);
	assert.equal(receipt.verified_rotations, 1);
	assert.equal(receipt.transcript_sha256, q.approved);
	assert.ok(!JSON.stringify(receipt).includes(q.proposal.intent.credential_id));
	assert.equal(db.prepare("SELECT count(*) AS value FROM app_moment_producers").get().value, 1);
	db.close();
});
