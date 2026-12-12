import { version } from "../package.json";


/**
 * The release-artifact workflow replaces this source file immediately before
 * bundling. Keeping a safe development value makes local builds explicit
 * without pretending they are a qualified release artifact.
 */
export const RELEASE_VERSION = version;
export const RELEASE_SOURCE_SHA = "development";
