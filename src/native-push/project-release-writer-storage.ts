import {sha256Hex} from "../crypto";
import {closed} from "../surface-push/issuer-wire";
import {canonical, need} from "../surface-push/wire";
import {decodeProjectReleaseDescriptor} from "./project-release-catalog";

const digest = /^[a-f0-9]{64}$/;
const internalProfiles = new Set([
 "ios_internal", "ios_widget_internal", "macos_internal", "macos_widget_internal",
 "watch_moments_internal", "watch_widget_internal",
]);

// Keep these in parity with the protected Python publisher. The request
// supplies typed data and never controls SQL.
export const commitProjectCatalogSql = `WITH batch AS (
 SELECT json_extract(value,'$.family') family,
  json_extract(value,'$.descriptor_digest') descriptor_digest,
  json_extract(value,'$.profile') profile, json_extract(value,'$.platform') platform,
  json_extract(value,'$.bundle') bundle, json_extract(value,'$.build') build,
  json_extract(value,'$.source') source, json_extract(value,'$.artifact') artifact,
  json_extract(value,'$.executable') executable, json_extract(value,'$.expires_at') expires_at,
  json_extract(value,'$.descriptor') descriptor, json_extract(value,'$.provenance_digest') provenance_digest
 FROM json_each(?1)
), qualified AS (
 SELECT 1 WHERE (SELECT count(*) FROM batch)=CAST(?3 AS INTEGER)
 AND NOT EXISTS (SELECT 1 FROM apple_project_push_release_revoked_authorities WHERE authority=?2)
 AND NOT EXISTS (
   SELECT 1 FROM batch b JOIN (
     SELECT profile,platform,bundle,build,source,artifact,executable,descriptor FROM batch
     UNION ALL
     SELECT profile,platform,bundle,build,source,artifact,executable,descriptor
       FROM apple_project_push_releases
      WHERE authority=?2 AND retired=0 AND expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
   ) a ON a.profile=b.profile AND a.bundle=b.bundle AND a.build=b.build AND a.platform<>b.platform
   WHERE b.profile IN ('ios_widget_internal','ios_widget_testflight')
     AND b.platform IN ('ios','ipados') AND a.platform IN ('ios','ipados')
     AND (a.source<>b.source OR a.artifact<>b.artifact OR a.executable<>b.executable
          OR json_extract(a.descriptor,'$.extension_executable_sha256')
             IS NOT json_extract(b.descriptor,'$.extension_executable_sha256'))
 )
 AND NOT EXISTS (
   SELECT 1 FROM batch as b WHERE b.expires_at <= CAST(unixepoch('subsec')*1000 AS INTEGER)
   OR EXISTS (SELECT 1 FROM apple_project_push_releases a
      WHERE a.authority=?2 AND (a.family=b.family OR
        (a.profile=b.profile AND a.platform=b.platform AND a.bundle=b.bundle AND a.build=b.build))
      AND (a.family<>b.family OR a.retired<>0 OR a.descriptor_digest<>b.descriptor_digest OR a.descriptor<>b.descriptor
           OR a.profile<>b.profile OR a.platform<>b.platform OR a.bundle<>b.bundle OR a.build<>b.build))
 )
)
INSERT INTO apple_project_push_releases
 (authority,family,descriptor_digest,profile,platform,bundle,build,source,artifact,executable,expires_at,descriptor,provenance_digest)
 SELECT ?2,family,descriptor_digest,profile,platform,bundle,build,source,artifact,executable,expires_at,descriptor,provenance_digest
 FROM batch WHERE EXISTS(SELECT 1 FROM qualified)
 ON CONFLICT(authority,family) DO UPDATE SET family=excluded.family
 WHERE retired=0 AND descriptor=excluded.descriptor AND descriptor_digest=excluded.descriptor_digest
 RETURNING descriptor_digest`;
export const readProjectCatalogSql = `SELECT descriptor_digest FROM apple_project_push_releases
WHERE authority=?1 AND retired=0
 AND expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
 AND descriptor_digest IN (SELECT value FROM json_each(?2))
 AND NOT EXISTS (
   SELECT 1 FROM apple_project_push_release_revoked_authorities WHERE authority=?1
 )
ORDER BY descriptor_digest`;

function digestValue(value: unknown): value is string {
 return typeof value === "string" && digest.test(value);
}

function boundedBatch(value: unknown): asserts value is unknown[] {
 need(Array.isArray(value) && value.length >= 1 && value.length <= 5, "invalid_project_catalog_batch");
}

function sameDigests(actual: readonly {descriptor_digest: string}[], required: readonly string[]) {
 return canonical(actual.map(row => row.descriptor_digest).sort()) === canonical(required);
}

export async function executeProjectCatalogCommand(
 db: D1Database, authority: string, value: unknown, current: () => boolean, now = Date.now,
) {
 need(digestValue(authority) && current(), "project_catalog_writer_unavailable",403);
 need(value !== null && typeof value === "object" && !Array.isArray(value));
 const op = Object.getOwnPropertyDescriptor(value,"operation")?.value;
 if (op === "readback") {
  closed(value,["operation","authority","digests"]);
  need(value.authority === authority);
  boundedBatch(value.digests);
  need(value.digests.every(digestValue) && new Set(value.digests).size === value.digests.length);
  const rows = await db.prepare(readProjectCatalogSql).bind(authority,canonical(value.digests))
   .all<{descriptor_digest:string}>();
  need(current() && rows.success,"project_catalog_readback_unavailable",503);
  return rows.results;
 }
 need(op === "commit");
 closed(value,["operation","authority","rows"]);
 need(value.authority === authority);
 boundedBatch(value.rows);
 const rows = await Promise.all(value.rows.map(async entry => {
  closed(entry,["descriptor","provenance_digest"]);
  const raw = entry.descriptor, provenance = entry.provenance_digest;
  need(typeof raw === "string" && digestValue(provenance));
  const decoded = decodeProjectReleaseDescriptor(raw,now());
  const {profile,platform,bundle_id:bundle,build,source_sha:source,signed_artifact_sha256:artifact,
   signed_executable_sha256:executable,extension_executable_sha256:extension,expires_at_ms:expires_at} = decoded;
  need(internalProfiles.has(profile));
  const family = await sha256Hex(canonical([profile,platform,bundle,build,source,artifact,executable,extension]));
  return {family,profile,platform,bundle,build,source,artifact,executable,expires_at,
   descriptor:raw,descriptor_digest:await sha256Hex(raw),provenance_digest:provenance};
 }));
 const scope = (row: typeof rows[number]) => canonical([row.profile,row.platform,row.bundle,row.build]);
 need(new Set(rows.map(scope)).size === rows.length && current(),"invalid_project_catalog_batch");
 const expected = rows.map(row => row.descriptor_digest).sort();
 const committed = await db.prepare(commitProjectCatalogSql).bind(canonical(rows),authority,rows.length)
  .all<{descriptor_digest:string}>();
 need(current() && committed.success && sameDigests(committed.results,expected),"project_catalog_commit_unconfirmed",503);
 return committed.results;
}
