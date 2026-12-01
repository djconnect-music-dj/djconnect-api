import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { prepareEnrollment } from "./prepare-producer-enrollment.mjs";

const accountPattern = /^[a-f0-9]{32}$/;
const uuidPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const runPattern = /^[1-9][0-9]{0,19}$/;
const shaPattern = /^[a-f0-9]{40}$/;
const digestPattern = /^[a-f0-9]{64}$/;
const workerNames = ["djconnect-moment-callback-signer", "djconnect-moment-core-authority"];

export const verifyRegistration = `
SELECT 1 AS enrolled FROM app_moment_producers p
JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.installation AND t.disabled=0
WHERE p.audience=? AND p.generation=? AND p.expires_at_ms=? AND p.core_public_spki=?
 AND p.callback_origin=? AND p.callback_signer_id=? AND p.credential_id=? AND p.installation=?
 AND p.withdrawn=0 AND p.expires_at_ms>CAST(unixepoch('subsec')*1000 AS INTEGER)`.trim();

export class RegistryFailure extends Error {
	constructor(stage, { httpStatus, providerCode } = {}) {
		super("Moment registry operation rejected");
		this.stage = stage;
		this.httpStatus = httpStatus;
		this.providerCode = providerCode;
	}
	toReceipt() {
		return { stage: this.stage, http_status: this.httpStatus, provider_code: this.providerCode };
	}
}

function requireValue(ok, stage) {
	if (!ok) throw new RegistryFailure(stage);
}

function exactWorkers(items) {
	return Array.isArray(items) && items.length === workerNames.length
		&& items.every((name, index) => name === workerNames[index]);
}

export async function runBoundQuery(url, token, sql, params, fetcher, phase) {
	let response;
	try {
		response = await fetcher(url, {
			method: "POST",
			redirect: "error",
			headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
			body: JSON.stringify({ sql, params: params.map(String) }),
			signal: AbortSignal.timeout(15_000),
		});
	} catch {
		throw new RegistryFailure(`${phase}_transport`);
	}
	let body;
	try {
		body = await response.json();
	} catch {
		throw new RegistryFailure(`${phase}_response`, { httpStatus: response.status });
	}
	if (!response.ok || body?.success !== true || !Array.isArray(body.result)
		|| body.result.length !== 1 || body.result[0]?.success !== true) {
		const providerCode = body?.errors?.[0]?.code;
		throw new RegistryFailure(`${phase}_provider`, {
			httpStatus: response.status,
			providerCode: Number.isSafeInteger(providerCode) && providerCode >= 0 && providerCode <= 999999
				? providerCode : undefined,
		});
	}
	const rows = body.result[0].results;
	requireValue(Array.isArray(rows) && rows.length === 1 && rows[0]?.enrolled === 1
		&& Object.keys(rows[0]).length === 1, `${phase}_row`);
}

export async function enrollApprovedProducer({
	manifest, deployment, proposal, authorityConfig, approvedCoreSha, token,
	fetcher = fetch, now = Date.now,
}) {
	const registry = manifest?.producer_registry;
	const source = manifest?.source;
	const approval = manifest?.approval;
	const account = manifest?.provider?.account_id;
	const database = authorityConfig?.d1_databases?.[0];

	requireValue(typeof token === "string" && /^[A-Za-z0-9_.-]{20,256}$/.test(token), "credential_input");
	requireValue(shaPattern.test(approvedCoreSha) && manifest?.schema_version === 1
		&& manifest.kind === "djconnect_moment_private_worker_initial_deployment"
		&& approval?.state === "APPROVED" && digestPattern.test(approval.transcript_sha256)
		&& Number.isSafeInteger(approval.expires_at_ms) && approval.expires_at_ms > now()
		&& registry?.action === "enroll_initial" && registry.state === "APPROVED"
		&& runPattern.test(registry.private_deployment_run) && shaPattern.test(registry.private_deployment_core_sha)
		&& source?.repository === "djconnect-music-dj/djconnect-api" && shaPattern.test(source.sha)
		&& runPattern.test(source.artifact_id) && digestPattern.test(source.artifact_sha256)
		&& accountPattern.test(account) && exactWorkers(manifest?.provider?.workers)
		&& authorityConfig?.name === workerNames[1] && authorityConfig.workers_dev === false
		&& authorityConfig.d1_databases.length === 1 && database?.binding === "DB"
		&& database.database_name === "djconnect_api" && uuidPattern.test(database.database_id)
		&& registry.database_id === database.database_id, "manifest_scope");

	requireValue(deployment?.schema_version === 1 && deployment.kind === "private_moment_workers_deployed"
		&& deployment.repository === source.repository && deployment.source_sha === source.sha
		&& deployment.artifact_id === source.artifact_id && deployment.artifact_sha256 === source.artifact_sha256
		&& deployment.transcript_sha256 === approval.transcript_sha256
		&& deployment.workflow_run === registry.private_deployment_run
		&& deployment.core_manifest_sha === registry.private_deployment_core_sha
		&& exactWorkers(deployment.versions?.map(item => item.worker))
		&& deployment.versions.every(item => uuidPattern.test(item.version)), "private_deployment_receipt");

	let prepared;
	try {
		prepared = prepareEnrollment(proposal, approval.transcript_sha256, now());
	} catch {
		throw new RegistryFailure("producer_proofs");
	}
	requireValue(prepared.source_sha === source.sha && prepared.artifact_sha256 === source.artifact_sha256
		&& approval.expires_at_ms <= proposal.intent.expires_at_ms && approval.expires_at_ms > now(), "producer_scope");
	const url = `https://api.cloudflare.com/client/v4/accounts/${account}/d1/database/${database.database_id}/query`;
	await runBoundQuery(url, token, prepared.sql, prepared.params, fetcher, "insert");
	await runBoundQuery(url, token, verifyRegistration, prepared.params.slice(0, 8), fetcher, "readback");
	return { schema_version: 1, kind: "private_moment_producer_enrolled", source_sha: source.sha,
		artifact_id: source.artifact_id, approved_core_sha: approvedCoreSha,
		private_deployment_run: registry.private_deployment_run, verified_enrollments: 1 };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		const [manifestPath, deploymentPath, configPath, approvedCoreSha] = process.argv.slice(2);
		requireValue(process.argv.length === 6, "local_inputs");
		const files = await Promise.all([manifestPath, deploymentPath, configPath].map(name => readFile(name)));
		requireValue(files.every(file => file.length <= 16_384), "local_inputs");
		const [manifest, deployment, authorityConfig] = files.map(file => JSON.parse(file));
		const rawProposal = process.env.MOMENT_PRIVATE_APPROVED_PROPOSAL ?? "";
		requireValue(rawProposal.length <= 8192, "proposal_input");
		const receipt = await enrollApprovedProducer({
			manifest, deployment, authorityConfig, approvedCoreSha,
			proposal: JSON.parse(rawProposal), token: process.env.MOMENT_PRODUCER_D1_API_TOKEN,
		});
		process.stdout.write(JSON.stringify(receipt) + "\n");
	} catch (error) {
		const diagnostic = error instanceof RegistryFailure ? error.toReceipt() : { stage: "local_inputs" };
		process.stderr.write(`Moment enrollment could not be verified. Check protected registry state before retrying. ${JSON.stringify(diagnostic)}\n`);
		process.exitCode = 1;
	}
}
