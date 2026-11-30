import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { stageCallbackOperatorSecret } from "./stage-callback-operator-secret.mjs";

const sourceSha = "a".repeat(40);
const artifactId = "123";
const secretName = "MOMENT_CALLBACK_OPERATOR_KEY";

function github(initiallyPresent = false, competingSetter = false) {
	let present = initiallyPresent;
	let payments = 0;
	let looks = 0;
	let publicKey;
	let serializedPrivate;
	const execute = (args, input) => {
		if (args[0] === "repo") return JSON.stringify({
			nameWithOwner: "djconnect-music-dj/djconnect-api", viewerPermission: "ADMIN",
		});
		if (args[0] === "api" && args[1].includes("/environments/")) {
			return JSON.stringify({
				deployment_branch_policy: { protected_branches: true },
				protection_rules: [{ type: "required_reviewers", reviewers: [{}] }],
			});
		}
		if (args[0] === "api" && args[1].includes("/artifacts/")) {
			return JSON.stringify({ expired: false, name: `moment-private-workers-${sourceSha}`, workflow_run: { id: 456 } });
		}
		if (args[0] === "api" && args[1].includes("/runs/")) {
			return JSON.stringify({ head_sha: sourceSha, head_branch: "main", event: "workflow_run",
				conclusion: "success", path: ".github/workflows/moment-private-worker-artifact.yml" });
		}
		if (args[0] === "secret" && args[1] === "list") {
			looks += 1;
			if (competingSetter && looks === 2) present = true;
			return JSON.stringify(present ? [{ name: secretName }] : []);
		}
		assert.deepEqual(args, ["secret", "set", secretName, "--repo",
			"djconnect-music-dj/djconnect-api", "--env", "moment-private-workers-production"]);
		assert.equal(present, false);
		assert.ok(Buffer.isBuffer(input));
		const value = JSON.parse(input);
		assert.equal(value.role, "callback");
		const key = createPrivateKey({ key: Buffer.from(value.key, "base64url"), type: "pkcs8", format: "der" });
		publicKey = createPublicKey(key).export({ type: "spki", format: "der" }).toString("base64url");
		serializedPrivate = value.key;
		payments += 1;
		present = true;
		return "";
	};
	return { execute, writes: () => payments, publicKey: () => publicKey, privateKey: () => serializedPrivate };
}

async function withStore(run) {
	const directory = await mkdtemp(join(tmpdir(), "callback-custody-test-"));
	try {
		await run(directory);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
}

test("stages one sealed environment key and emits public metadata only", async () => {
	await withStore(async (directory) => {
		const service = github();
		const args = { directory, sourceSha, artifactId, execute: service.execute };
		const receipt = await stageCallbackOperatorSecret(args);
		assert.equal(receipt.state, "staged");
		assert.equal(receipt.public_spki, service.publicKey());
		assert.ok(!JSON.stringify(receipt).includes(service.privateKey()));
		assert.deepEqual(await stageCallbackOperatorSecret(args), { state: "already_present" });
		assert.equal(service.writes(), 1);
	});
});

test("never creates a new key when the protected secret already exists", async () => {
	await withStore(async (directory) => {
		const service = github(true);
		const result = await stageCallbackOperatorSecret({ directory, sourceSha, artifactId, execute: service.execute,
			createKey: async () => { assert.fail("existing protected secret allowed new key"); } });
		assert.deepEqual(result, { state: "already_present" });
		assert.equal(service.writes(), 0);
	});
});

test("rejects another observed setter before the initial upload", async () => {
	await withStore(async (directory) => {
		const service = github(false, true);
		await assert.rejects(stageCallbackOperatorSecret({ directory, sourceSha, artifactId, execute: service.execute }));
		assert.equal(service.writes(), 0);
	});
});
