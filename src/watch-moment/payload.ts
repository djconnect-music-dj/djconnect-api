import { sha256Hex } from "../crypto";
import { resolveSupportedLanguage } from "../messages";
import { momentDJNames, momentTitles } from "./title-catalogue";
import { need, type MomentEvent } from "./wire";

const copy = {
	en: ["New DJ Moment", "Your DJ has something new for you.", "Your DJ"],
	nl: ["Nieuw DJ Moment", "Je DJ heeft iets nieuws voor je.", "Je DJ"],
	de: ["Neuer DJ-Moment", "Dein DJ hat etwas Neues für dich.", "Dein DJ"],
	fr: ["Nouveau Moment DJ", "Votre DJ a du nouveau pour vous.", "Votre DJ"],
	es: ["Nuevo Momento DJ", "Tu DJ tiene algo nuevo para ti.", "Tu DJ"],
} as const;

/** API proposes a structured internal destination, never a URL or an access grant. */
export async function buildMomentNotification(event: MomentEvent, recipientBinding: string, expiresAt: number, locatorExpiry?: number) {
	if (locatorExpiry !== undefined) {
		need(Number.isSafeInteger(locatorExpiry) && locatorExpiry >= expiresAt && locatorExpiry <= event.expires_at_ms);
	}
	const language = resolveSupportedLanguage(event.locale);
	const [legacyTitle, legacyBody, genericDJ] = copy[language];
	const hasPresentation = event.moment_title_kind !== undefined || event.dj_persona !== undefined;
	const dj = event.dj_persona === undefined ? genericDJ : momentDJNames[event.dj_persona][language];
	const kind = event.moment_title_kind === undefined ? legacyTitle : momentTitles[event.moment_title_kind][language];
	const title = hasPresentation ? dj : legacyTitle;
	const body = hasPresentation ? kind : legacyBody;
	const collapse = await sha256Hex(JSON.stringify([recipientBinding, event.ha_install_id, event.session_id, event.moment_id]));
	const thread = await sha256Hex(JSON.stringify([recipientBinding, event.ha_install_id, event.session_id]));
	const payload = {
		aps: { alert: { title: `DJConnect · ${title}`, body }, sound: "default", category: "DJCONNECT_MOMENT_V1", "thread-id": thread },
		version: event.version, event_type: event.event_type, event_id: event.event_id,
		open_target: "dj_moment", session_id: event.session_id, moment_id: event.moment_id,
		transport_expires_at_ms: expiresAt,
		...(locatorExpiry === undefined ? {} : { locator_expires_at_ms: locatorExpiry }),
	};
	return { payload, headers: { "apns-collapse-id": collapse, "apns-expiration": String(Math.floor(expiresAt / 1000)), "apns-priority": "10" } };
}
