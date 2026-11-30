import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { enrollApprovedProducer } from "./enroll-approved-producer.mjs";
import { enrollmentTranscript } from "./prepare-producer-enrollment.mjs";

const sha = symbol => symbol.repeat(40);
const digest = symbol => symbol.repeat(64);
const version = "12345678-1234-1234-1234-123456789012";
const workers = ["djconnect-moment-callback-signer", "djconnect-moment-core-authority"];

function fixture({ expired = false, credentialDisabled = false } = {}) {
	const now = Date.now();
	const key = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" });
	const core = key(), callback = key();
	const spki = pair => pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url");
	const intent = {
		schema: 1, api_origin: "https://api.djconnect.dev", artifact_sha256: digest("a"),
		source_sha: sha("b"), audience: "fixture-audience", callback_origin: "https://fixture.example",
		callback_public_spki: spki(callback), callback_signer_id: "fixture-callback",
		core_public_spki: spki(core), credential_id: "fixture-credential", entry_id: "fixture-entry",
		expires_at_ms: expired ? now - 1000 : now + 60_000, generation: 1, installation: "fixture-installation",
	};
	const transcript = enrollmentTranscript(intent);
	const proof = pair => sign("sha256", transcript, { key: pair.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
	const transcriptDigest = createHash("sha256").update(transcript).digest("hex");
	const proposal = { intent, core_proof: proof(core), callback_proof: proof(callback) };
	const repository = "djconnect-music-dj/djconnect-api";
	const manifest = {
		schema_version: 1, kind: "djconnect_moment_private_worker_initial_deployment",
		approval: { state: "APPROVED", transcript_sha256: transcriptDigest, expires_at_ms: intent.expires_at_ms },
		source: { repository, sha: intent.source_sha, artifact_id: "123", artifact_sha256: intent.artifact_sha256 },
		provider: { account_id: "f".repeat(32), workers },
		producer_registry: { state: "APPROVED", action: "enroll_initial", private_deployment_run: "456",
			private_deployment_core_sha: sha("c"), database_id: version },
	};
	const deployment = {
		schema_version: 1, kind: "private_moment_workers_deployed", repository, source_sha: intent.source_sha,
		artifact_id: manifest.source.artifact_id, artifact_sha256: intent.artifact_sha256,
		transcript_sha256: transcriptDigest, workflow_run: "456", core_manifest_sha: sha("c"),
		versions: workers.map(worker => ({ worker, version })),
	};
	const authorityConfig = { name: workers[1], workers_dev: false,
		d1_databases: [{ binding: "DB", database_name: "djconnect_api", database_id: version }] };
	const database = new DatabaseSync(":memory:");
	for (const migration of ["0002_install_tokens.sql", "0022_app_moment_producers.sql"]) {
		database.exec(readFileSync(new URL(`../../migrations/${migration}`, import.meta.url), "utf8"));
	}
	database.prepare(`INSERT INTO install_tokens (id,ha_install_id,token_hash,token_prefix,disabled)
		VALUES (?,?,?,?,?)`).run(intent.credential_id, intent.installation, "fixture-digest", "fixture-prefix",
			Number(credentialDisabled));
	let queries = 0;
	const fetcher = async (url, options) => {
		assert.match(url, /^https:\/\/api\.cloudflare\.com\/client\/v4\/accounts\/[a-f0-9]{32}\/d1\/database\/[a-f0-9-]+\/query$/);
		assert.equal(options.method, "POST");
		assert.equal(options.redirect, "error");
		const query = JSON.parse(options.body);
		assert.deepEqual(Object.keys(query), ["sql", "params"]);
		assert.ok(query.params.every(param => typeof param === "string"));
		queries += 1;
		const results = database.prepare(query.sql).all(...query.params);
		return Response.json({ success: true, result: [{ success: true, results }] });
	};
	return {
		input: { manifest, deployment, proposal, authorityConfig, approvedCoreSha: sha("d"),
			token: "non-production-provider-fixture", now: () => now - (expired ? 2000 : 0), fetcher },
		queries: () => queries,
		close: () => database.close(),
	};
}

test("executes one exact fixed insert and verifies the same active producer without returning scope data", async () => {
	const t = fixture();
	try {
		const receipt = await enrollApprovedProducer(t.input);
		assert.equal(receipt.verified_enrollments, 1);
		assert.equal(t.queries(), 2);
		assert.ok(!JSON.stringify(receipt).includes(t.input.proposal.intent.installation));
		await assert.rejects(enrollApprovedProducer(t.input));
		assert.equal(t.queries(), 3);
	} finally {
		t.close();
	}
});

test("rejects altered release, unrelated database and callback proof before egress", async () => {
	const t = fixture();
	try {
		await assert.rejects(enrollApprovedProducer({ ...t.input, deployment: { ...t.input.deployment, source_sha: sha("e") } }));
		await assert.rejects(enrollApprovedProducer({ ...t.input, authorityConfig: { ...t.input.authorityConfig, d1_databases: [] } }));
		t.input.proposal.callback_proof = "9".repeat(86);
		await assert.rejects(enrollApprovedProducer(t.input));
		assert.equal(t.queries(), 0);
	} finally {
		t.close();
	}
});

test("database's own clock and active install authority prevent late or withdrawn enrollment", async () => {
	for (const config of [{ expired: true }, { credentialDisabled: true }]) {
		const t = fixture(config);
		try {
			await assert.rejects(enrollApprovedProducer(t.input));
			assert.equal(t.queries(), 1);
		} finally {
			t.close();
		}
	}
});

test("separates a rejected provider write from an uncertain readback without exposing private data", async () => {
	const t = fixture();
	try {
		const privateText = t.input.proposal.intent.installation;
		const providerFailure = Response.json({ success: false, errors: [{ code: 7403, message: privateText }] },
			{ status: 403 });
		await assert.rejects(enrollApprovedProducer({ ...t.input, fetcher: async () => providerFailure }), error => {
			assert.deepEqual(JSON.parse(JSON.stringify(error.toReceipt())), {
				stage: "insert_provider", http_status: 403, provider_code: 7403,
			});
			return !JSON.stringify(error.toReceipt()).includes(privateText);
		});
		await assert.rejects(enrollApprovedProducer({ ...t.input, fetcher: async (url, options) => {
			if (t.queries() === 0) return t.input.fetcher(url, options);
			return Response.json({ success: true, result: [{ success: true, results: [] }] });
		} }), error => error.toReceipt().stage === "readback_row");
		assert.equal(t.queries(), 1);
	} finally {
		t.close();
	}
});
