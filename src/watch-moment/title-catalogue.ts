import type { SupportedLanguage } from "../messages";

// DJ Moment catalogue labels from Core requested_moment_inventory.FAMILIES,
// plus Core track_start_announcement.LABELS. No publication prose goes to APNs.
export const momentTitles = {
	music_origin: { en: "Where do I know this song from?", nl: "Waar ken ik dit nummer van?", de: "Woher kenne ich dieses Lied?", fr: "D’où est-ce que je connais ce morceau ?", es: "¿De qué me suena esta canción?" },
	recording_story: { en: "Recording story", nl: "Opnameverhaal", de: "Aufnahmegeschichte", fr: "Histoire de l’enregistrement", es: "Historia de la grabación" },
	work_composers: { en: "The composers", nl: "De componisten", de: "Die Komponisten", fr: "Les compositeurs", es: "Los compositores" },
	artist_story: { en: "Artist story", nl: "Artiestenverhaal", de: "Künstlergeschichte", fr: "Histoire de l’artiste", es: "Historia del artista" },
	album_story: { en: "Album story", nl: "Albumverhaal", de: "Albumgeschichte", fr: "Histoire de l’album", es: "Historia del álbum" },
	genre_context: { en: "Genre context", nl: "Genrecontext", de: "Genre-Kontext", fr: "Contexte du genre", es: "Contexto del género" },
	live_impression: { en: "Live impression", nl: "Live-impressie", de: "Live-Eindruck", fr: "Impression live", es: "Impresión en vivo" },
	shared_producer: { en: "A shared producer", nl: "Een gedeelde producer", de: "Ein gemeinsamer Produzent", fr: "Un producteur en commun", es: "Un productor en común" },
	producer_recommendation: { en: "Explore a producer", nl: "Ontdek een producer", de: "Einen Produzenten entdecken", fr: "Découvrir un producteur", es: "Descubrir un productor" },
	album_continuity: { en: "Back to this album", nl: "Terug naar dit album", de: "Zurück zu diesem Album", fr: "Retour à cet album", es: "Volver a este álbum" },
	dj_bulletin: { en: "DJ Bulletin", nl: "DJ Bulletin", de: "DJ-Bulletin", fr: "Bulletin du DJ", es: "Boletín del DJ" },
	music_announcement: { en: "Music announcement", nl: "Muziek aankondiging", de: "Musikankündigung", fr: "Annonce musicale", es: "Anuncio musical" },
} as const satisfies Record<string, Record<SupportedLanguage, string>>;

export type MomentTitleKind = keyof typeof momentTitles;

export function isMomentTitleKind(value: unknown): value is MomentTitleKind {
	return typeof value === "string" && Object.hasOwn(momentTitles, value);
}
