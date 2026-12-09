import type { WatchDispatchScope } from "./dispatch-identity";
import { WatchRestoreAuthority, type WatchPreferenceState } from "./restore-authority";
import type { ConfirmWatchPreferenceAcceptance } from "./preference-acceptance";

interface WatchTransitionPorts {
	readback(): Promise<WatchPreferenceState | null>;
	/** The owning actor checks live credentials, pairing and the original deadline synchronously. */
	assertCurrent(): void;
	/** Submit the original revision-guarded CAS without changing its signed intent. */
	submit(previous: WatchPreferenceState): Promise<unknown>;
	/** Private signed owner only; never supplied by a payload or D1 read. */
	confirmAcceptance?: ConfirmWatchPreferenceAcceptance;
	beforeSubmit?: () => Promise<boolean>;
	checkReplay?: () => boolean;
}

function matches(left: WatchPreferenceState, right: WatchPreferenceState): boolean {
	return left.revision === right.revision && left.operation === right.operation &&
		left.body_hash === right.body_hash && left.enabled === right.enabled && left.sealed === right.sealed;
}

function assertCurrent(ports: WatchTransitionPorts): void {
	const result: unknown = ports.assertCurrent();
	if (result === undefined) return;
	void Promise.resolve(result).catch(() => undefined);
	throw new TypeError("Watch transition authority must be synchronous");
}

/** Stable actor only. Call with states derived from the already verified signed transition. */
export async function runWatchRestoreTransition(
	authority: WatchRestoreAuthority, scope: WatchDispatchScope,
	expectedRevision: number, next: WatchPreferenceState, ports: WatchTransitionPorts,
): Promise<"confirmed" | "unavailable" | "unknown"> {
	const binding = Object.freeze({ ...scope });
	const after = Object.freeze({ ...next });
	if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0 || after.revision !== expectedRevision + 1) return "unavailable";
	const confirm = (observed: WatchPreferenceState) => ports.confirmAcceptance
		? ports.confirmAcceptance(binding, observed, () => {assertCurrent(ports);return Date.now();})
		: authority.confirm(binding, observed);
	let reserved = false;
	try {
		assertCurrent(ports);
		const observed = await ports.readback();
		if (!observed) return "unavailable";
		if (matches(observed, after)) {
			assertCurrent(ports);
			const state = authority.classifyObservation(binding, observed);
			if (ports.checkReplay && !ports.checkReplay()) return "unknown";
			if (state === "confirmed") return "confirmed";
			if (state !== "pending") return "unavailable";
			reserved = true;
			return confirm(observed) ? "confirmed" : "unknown";
		}
		if (observed.revision !== expectedRevision || authority.classifyObservation(binding, observed) !== "confirmed") return "unavailable";
		assertCurrent(ports);
		// Once reservation is attempted, an error may leave durable pending state.
		reserved = true;
		if (!await authority.begin(binding, observed, after)) return "unavailable";
		assertCurrent(ports);
		if (authority.classifyObservation(binding, after) !== "pending") return "unknown";
		if (ports.beforeSubmit && !await ports.beforeSubmit()) return "unknown";
		assertCurrent(ports);
		if (authority.classifyObservation(binding, after) !== "pending") return "unknown";
		await ports.submit(observed);
		const committed = await ports.readback();
		if (!committed || !matches(committed, after)) return "unknown";
		assertCurrent(ports);
		return confirm(committed) ? "confirmed" : "unknown";
	} catch {
		return reserved ? "unknown" : "unavailable";
	}
}
