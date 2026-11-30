import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { privateDirectory, readPrivate, writePrivate } from "../../qualification/rendezvous/local-native-files.mjs";
import { createCustodyKey } from "./operator-custody.mjs";

const repository = "djconnect-music-dj/djconnect-api";
const environment = "moment-private-workers-production";
const keyName = "MOMENT_CALLBACK_OPERATOR_KEY";
const checkout = fileURLToPath(new URL("../../", import.meta.url));
const environmentResource = `repos/${repository}/environments/${environment}`;

function requireValue(ok) {
	if (!ok) throw new Error("Moment signer custody preparation rejected");
}

function gh(args, input) {
	const child = spawnSync("gh", args, {
		input, encoding: "utf8", timeout: 15_000, maxBuffer: 64_000,
		env: { ...process.env, GH_PROMPT_DISABLED: "1", GH_DEBUG: "" },
	});
	requireValue(child.status === 0);
	return child.stdout;
}

export async function stageCallbackOperatorSecret({
	directory, sourceSha, artifactId, execute = gh, createKey = createCustodyKey,
}) {
	requireValue(/^[a-f0-9]{40}$/.test(sourceSha) && /^[1-9][0-9]+$/.test(artifactId));
	const store = await privateDirectory(directory, checkout);
	const repo = JSON.parse(execute(["repo", "view", repository, "--json", "nameWithOwner,viewerPermission"]));
	requireValue(repo.nameWithOwner === repository && repo.viewerPermission === "ADMIN");
	const protection = JSON.parse(execute(["api", environmentResource]));
	requireValue(protection.deployment_branch_policy?.protected_branches === true
		&& protection.protection_rules?.some(rule => rule.type === "required_reviewers" && rule.reviewers?.length > 0));
	const artifact = JSON.parse(execute(["api", `repos/${repository}/actions/artifacts/${artifactId}`]));
	const runId = String(artifact.workflow_run?.id);
	requireValue(artifact.expired === false && artifact.name === `moment-private-workers-${sourceSha}`
		&& /^[1-9][0-9]+$/.test(runId));
	const run = JSON.parse(execute(["api", `repos/${repository}/actions/runs/${runId}`]));
	requireValue(run.head_sha === sourceSha && run.head_branch === "main" && run.event === "workflow_run"
		&& run.conclusion === "success" && run.path === ".github/workflows/moment-private-worker-artifact.yml");

	function present() {
		const secrets = JSON.parse(execute(["secret", "list", "--repo", repository, "--env", environment, "--json", "name"]));
		requireValue(Array.isArray(secrets) && secrets.every(item => typeof item?.name === "string"));
		return secrets.some(item => item.name === keyName);
	}
	if (present()) return { state: "already_present" };

	// Each approved signer operator uses one dedicated store. Never overwrite
	// a local key or an observed remote secret, even after an uncertain write.
	await writePrivate(store, "callback-staging.lock", Buffer.from("initial"));
	const publicKey = await createKey(directory, "callback");
	requireValue(publicKey.role === "callback" && /^[A-Za-z0-9_-]{122}$/.test(publicKey.public_spki)
		&& /^[a-f0-9]{64}$/.test(publicKey.fingerprint_sha256) && !present());
	const privateKey = await readPrivate(store, "moment-operator-key.json", 512);
	try {
		execute(["secret", "set", keyName, "--repo", repository, "--env", environment], privateKey);
		requireValue(present());
		return {
			state: "staged", role: "callback", public_spki: publicKey.public_spki,
			fingerprint_sha256: publicKey.fingerprint_sha256, source_sha: sourceSha, artifact_id: artifactId,
		};
	} finally {
		privateKey.fill(0);
	}
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		const [directory, sourceSha, artifactId] = process.argv.slice(2);
		requireValue(process.argv.length === 5);
		const result = await stageCallbackOperatorSecret({ directory, sourceSha, artifactId });
		process.stdout.write(JSON.stringify(result) + "\n");
	} catch {
		process.stderr.write("Signer preparation was not verified. Check only custody metadata before retrying.\n");
		process.exitCode = 1;
	}
}
