import { fileURLToPath } from "node:url";
import momentBinding from "./deployment/moments/api-binding.json" with { type: "json" };
import buildInputs from "./rendezvous-build-inputs.json" with { type: "json" };
import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
	resolve: { alias: Object.fromEntries(Object.entries(buildInputs.aliases).map(([name, path]) => [name, fileURLToPath(new URL(path, import.meta.url))])) },
	plugins: [
		cloudflareTest({
			wrangler: { configPath: "./wrangler.jsonc" },
			miniflare: {
				workers: [{
					name: momentBinding.service,
					modules: true,
					script: `
						import { WorkerEntrypoint } from "cloudflare:workers";
						export class ${momentBinding.entrypoint} extends WorkerEntrypoint {
							resolveMomentProducer() { return null; }
						}
					`,
				}, {
					name: "djc-host-wake-consent-operator",
					modules: true,
					script: `
						import { WorkerEntrypoint } from "cloudflare:workers";
						export class HostWakeConsentOperator extends WorkerEntrypoint {
							receiveConsentIntent() { return new Response(null, {status: 404}); }
						}
					`,
				}],
			},
		}),
	],
	test: {
	},
});
