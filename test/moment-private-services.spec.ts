import { createExecutionContext, env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import apiBinding from "../deployment/moments/api-binding.json";
import signerConfigText from "../deployment/moments/callback-signer.jsonc?raw";
import authorityConfigText from "../deployment/moments/core-authority.jsonc?raw";
import * as callbackSigner from "../src/watch-moment/callback-signer-worker";
import worker from "../src/index";
import * as coreAuthority from "../src/watch-moment/authority-worker";

describe("private Moment service packaging", () => {
	const sharedConfig = {
		compatibility_date: "2026-06-20",
		workers_dev: false,
		preview_urls: false,
		send_metrics: false,
		observability: { enabled: false },
	};

	it("allowlists only the signer secret and the named RPC entrypoint", () => {
		const signer = JSON.parse(signerConfigText);
		expect(signer).toEqual({
			...sharedConfig,
			name: "djconnect-moment-callback-signer",
			main: "../../src/watch-moment/callback-signer-worker.ts",
			secrets: { required: ["MOMENT_CALLBACK_SIGNING_ASSIGNMENTS"] },
		});
		expect(Object.keys(callbackSigner).sort()).toEqual(["AppMomentCallbackSigner", "default"]);
	});

	it("allowlists only the existing D1 database and named signer service for the authority", () => {
		const authority = JSON.parse(authorityConfigText);
		expect(authority).toEqual({
			...sharedConfig,
			name: "djconnect-moment-core-authority",
			main: "../../src/watch-moment/authority-worker.ts",
			d1_databases: [{
				binding: "DB",
				database_name: "djconnect_api",
				database_id: "476a564f-08b2-4966-83b0-1221e2a4d063",
			}],
			services: [{
				binding: "MOMENT_CALLBACK_SIGNER",
				service: "djconnect-moment-callback-signer",
				entrypoint: "AppMomentCallbackSigner",
			}],
		});
		expect(apiBinding).toEqual({
			binding: "MOMENT_CORE_AUTHORITY",
			service: authority.name,
			entrypoint: "AppMomentCoreAuthority",
		});
		expect(Object.keys(coreAuthority).sort()).toEqual(["AppMomentCoreAuthority", "default"]);
	});

	it.each(["ios", "macos"])("binds the %s ingress and requires POST", async (platform) => {
		const url = `https://api.djconnect.dev/v1/push/moments/${platform}`;
		const response = await worker.fetch(new Request(url), env, createExecutionContext());
		expect(response.status).toBe(405);
		expect(response.headers.get("allow")).toBe("POST");
		expect(await response.json()).toMatchObject({ error: "moment_method" });
	});

	it.each([callbackSigner.default, coreAuthority.default])("answers default HTTP with an empty, uncached 404", async (worker) => {
		const response = worker.fetch();
		expect(response.status).toBe(404);
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(await response.text()).toBe("");
	});
});
