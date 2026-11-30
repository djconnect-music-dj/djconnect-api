import { expect, it } from "vitest";
import { sha256Hex } from "../src/crypto";
import type { AppEnv } from "../src/types";
import { watchDispatchActorName, watchDispatchScopeBinding } from "../src/watch-lifecycle/dispatch-identity";
import { createRestoredWatchSender, matchesRestoredWatchRecipient } from "../src/watch-lifecycle/restore-dispatch";

it("addresses the same actor only for the exact enrolled Watch scope", async () => {
	const scope = { installation: "home", receiver: "watch", incarnation: "pair-a",
		epoch: 1, key_fingerprint: "a".repeat(64) };
	const original = await watchDispatchActorName(scope);
	expect(original).toMatch(/^[a-f0-9]{64}$/);
	expect(await watchDispatchActorName({ ...scope })).toBe(original);
	const alternatives = await Promise.all([
		{ installation: "other-home" }, { receiver: "other-watch" }, { incarnation: "pair-b" },
		{ epoch: 2 }, { key_fingerprint: "b".repeat(64) },
	].map(update => watchDispatchActorName({ ...scope, ...update })));
	expect(new Set([original, ...alternatives]).size).toBe(6);
	expect(alternatives.every(name => /^[a-f0-9]{64}$/.test(name ?? ""))).toBe(true);
	expect(await watchDispatchActorName({ ...scope, epoch: 0 })).toBeNull();
	expect(await watchDispatchActorName({ ...scope, incarnation: "pair a" })).toBeNull();
});

it("recognizes separate Watch preference only on the exact restore sender and incarnation", async () => {
	const scope = { installation: "home", receiver: "watch", incarnation: "pair-a",
		epoch: 1, key_fingerprint: "a".repeat(64) };
	const sender = createRestoredWatchSender({} as AppEnv, {} as DurableObjectState,
		{} as DurableObjectNamespace, scope, () => 0);
	const original = await sha256Hex(watchDispatchScopeBinding(scope)!);
	const rePaired = await sha256Hex(watchDispatchScopeBinding({ ...scope, incarnation: "pair-b" })!);
	expect(await matchesRestoredWatchRecipient(sender, "home", original)).toBe(true);
	expect(await matchesRestoredWatchRecipient(sender, "home", rePaired)).toBe(false);
	expect(await matchesRestoredWatchRecipient(sender, "other-home", original)).toBe(false);
	expect(await matchesRestoredWatchRecipient(async () => ({ status: 200 }), "home", original)).toBe(false);
});
