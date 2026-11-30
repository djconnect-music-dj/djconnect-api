import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const output = process.argv[2];
if (!output || !isAbsolute(output) || resolve(output) === resolve(root) ||
	resolve(output).startsWith(resolve(root) + "/")) {
	throw new Error("Provide a new, absolute output directory outside the checkout");
}

const deployment = join(root, "deployment/moments");
const wrangler = join(root, "node_modules/wrangler/bin/wrangler.js");
const services = ["callback-signer", "core-authority"];
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");

mkdirSync(output);
const manifest = { schema: 1, services: [] };

for (const service of services) {
	const configPath = join(deployment, service + ".jsonc");
	const config = JSON.parse(readFileSync(configPath, "utf8"));
	const directory = join(output, service);
	mkdirSync(directory);
	const temporaryBundle = mkdtempSync(join(output, "bundle-"));
	try {
		execFileSync(process.execPath, [
			wrangler, "deploy", "--dry-run", "--config", configPath, "--outdir", temporaryBundle,
		], {
			cwd: root,
			env: { ...process.env, WRANGLER_SEND_METRICS: "false", WRANGLER_WRITE_LOGS: "false" },
			stdio: "inherit",
		});

		const artifactConfig = { ...config, main: "worker.mjs", no_bundle: true };
		const artifactConfigBytes = JSON.stringify(artifactConfig, null, 2) + "\n";
		const workerFilename = basename(config.main, ".ts") + ".js";
		const worker = readFileSync(join(temporaryBundle, workerFilename), "utf8")
			.replace(/\n\/\/# sourceMappingURL=[^\n]*\n?$/, "\n");
		writeFileSync(join(directory, "worker.mjs"), worker);
		writeFileSync(join(directory, "wrangler.jsonc"), artifactConfigBytes);
		manifest.services.push({
			worker: config.name,
			directory: service,
			worker_sha256: digest(worker),
			config_sha256: digest(artifactConfigBytes),
		});
	} finally {
		rmSync(temporaryBundle, { recursive: true, force: true });
	}
}

const binding = readFileSync(join(deployment, "api-binding.json"));
writeFileSync(join(output, "api-binding.json"), binding);
manifest.api_binding_sha256 = digest(binding);
writeFileSync(join(output, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
