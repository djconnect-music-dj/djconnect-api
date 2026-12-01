import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { prepareOriginRotation } from "./prepare-producer-origin-rotation.mjs";
import { RegistryFailure, runBoundQuery, verifyRegistration } from "./enroll-approved-producer.mjs";

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha = /^[a-f0-9]{40}$/;
const digest = /^[a-f0-9]{64}$/;
const runID = /^[1-9][0-9]{0,19}$/;
const signer = "djconnect-moment-callback-signer";
const authority = "djconnect-moment-core-authority";

function requireValue(ok, phase) {
	if (!ok) throw new RegistryFailure(phase);
}

export async function rotateApprovedProducerOrigin({ manifest, signerReceipt, proposal, authorityConfig,
	approvedCoreSha, workflowRun, token, fetcher = fetch, now = Date.now }) {
	const { approval, source, provider } = manifest ?? {};
	const databases = authorityConfig?.d1_databases;
	const database = databases?.[0];
	requireValue(typeof token === "string" && /^[A-Za-z0-9_.-]{20,256}$/.test(token), "credential_input");
	requireValue(sha.test(approvedCoreSha) && runID.test(workflowRun) && manifest?.schema_version === 1
		&& manifest.kind === "djconnect_private_moment_callback_origin_rotation" && approval?.state === "APPROVED"
		&& digest.test(approval.transcript_sha256) && digest.test(approval.predecessor_transcript_sha256)
		&& Number.isSafeInteger(approval.expires_at_ms) && approval.expires_at_ms > now()
		&& source?.repository === "djconnect-music-dj/djconnect-api" && sha.test(source.sha)
		&& runID.test(source.artifact_id) && runID.test(source.artifact_workflow_run) && digest.test(source.artifact_sha256)
		&& /^[a-f0-9]{32}$/.test(provider?.account_id) && uuid.test(provider.database_id)
		&& uuid.test(provider.previous_signer_version) && uuid.test(provider.authority_version)
		&& authorityConfig?.name === authority && authorityConfig.workers_dev === false
		&& Array.isArray(databases) && databases.length === 1 && database.binding === "DB"
		&& database.database_name === "djconnect_api" && database.database_id === provider.database_id, "manifest_scope");
	requireValue(signerReceipt?.kind === "private_moment_callback_rotation_staged" && signerReceipt.schema_version === 1
		&& signerReceipt.worker === signer && signerReceipt.core_manifest_sha === approvedCoreSha
		&& signerReceipt.workflow_run === workflowRun && signerReceipt.artifact_sha256 === source.artifact_sha256
		&& signerReceipt.previous_signer_version === provider.previous_signer_version
		&& signerReceipt.authority_version === provider.authority_version
		&& uuid.test(signerReceipt.active_signer_version) && signerReceipt.active_signer_version !== provider.previous_signer_version
		&& signerReceipt.transcript_sha256 === approval.transcript_sha256
		&& signerReceipt.callback_proof === proposal.callback_proof, "signer_receipt");
	let prepared;
	try {
		prepared = prepareOriginRotation(proposal, approval.transcript_sha256, approval.predecessor_transcript_sha256, now());
	} catch {
		throw new RegistryFailure("producer_proofs");
	}
	requireValue(prepared.source_sha === source.sha && prepared.artifact_sha256 === source.artifact_sha256
		&& approval.expires_at_ms > now() && approval.expires_at_ms <= proposal.intent.expires_at_ms, "producer_scope");
	const url = `https://api.cloudflare.com/client/v4/accounts/${provider.account_id}/d1/database/${database.database_id}/query`;
	await runBoundQuery(url, token, prepared.sql, prepared.params, fetcher, "rotate");
	await runBoundQuery(url, token, verifyRegistration, prepared.readback_params, fetcher, "readback");
	return { schema_version: 1, kind: "private_moment_callback_origin_rotated", approved_core_sha: approvedCoreSha,
		transcript_sha256: approval.transcript_sha256, active_signer_version: signerReceipt.active_signer_version,
		workflow_run: workflowRun, verified_rotations: 1 };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		const [manifestPath, signerPath, configPath, approvedCoreSha, workflowRun] = process.argv.slice(2);
		requireValue(process.argv.length === 7, "local_inputs");
		const files = await Promise.all([manifestPath, signerPath, configPath].map(name => readFile(name)));
		requireValue(files.every(file => file.length <= 16_384), "local_inputs");
		const [manifest, signerReceipt, authorityConfig] = files.map(file => JSON.parse(file));
		const rawPrevious = process.env.MOMENT_PRIVATE_APPROVED_PROPOSAL ?? "";
		const rawRequest = process.env.MOMENT_ORIGIN_ROTATION_REQUEST ?? "";
		requireValue(rawPrevious.length <= 8192 && rawRequest.length <= 4096, "proposal_input");
		const request = JSON.parse(rawRequest);
		requireValue(request && Object.keys(request).length === 2 && Object.hasOwn(request, "core_proof")
			&& Object.hasOwn(request, "intent"), "proposal_input");
		const proposal = { ...request, previous: JSON.parse(rawPrevious), callback_proof: signerReceipt.callback_proof };
		const receipt = await rotateApprovedProducerOrigin({ manifest, signerReceipt, authorityConfig, approvedCoreSha,
			workflowRun, proposal, token: process.env.MOMENT_PRODUCER_D1_API_TOKEN });
		process.stdout.write(JSON.stringify(receipt) + "\n");
	} catch (error) {
		const diagnostic = error instanceof RegistryFailure ? error.toReceipt() : { stage: "local_inputs" };
		process.stderr.write(`Moment origin rotation could not be verified. Check protected provider state before retrying. ${JSON.stringify(diagnostic)}\n`);
		process.exitCode = 1;
	}
}
