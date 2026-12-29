"""Private, explicitly bound project release intake; no CLI, auth or provider."""
from dataclasses import dataclass

from project_release_actions_evidence import VerifiedProjectReleaseArtifacts
from project_release_controller_authority import QualifiedControllerPolicy, monitored_project_release
from verified_iphone_release import REPOSITORY_ID, canonical, decode, fits, require, sha256


@dataclass(frozen=True)
class ApprovedProjectReleaseIntake:
    controller: QualifiedControllerPolicy
    # Stable revocable runtime authority slot, out-of-band from all artifacts.
    authority: str


# One SQLite/D1 statement. Every row must be admissible against the same
# snapshot before any INSERT. Retired/revoked/ambiguous tuples stay closed.
# ON CONFLICT replay is byte-identical and never overwrites provenance.
_WRITE = """
WITH batch AS (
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
 RETURNING descriptor_digest
"""


def ingest_exact_project_release(approved, run_id, attempt, *, read, query):
    """Authenticate and retain the whole immutable attempt or nothing.

    Both ports must be bound by protected composition. In particular `query`
    is only the existing exact-catalog credential port, never a request-supplied
    callback, public Worker binding, or broad SQL entry point.
    """
    require(type(approved) is ApprovedProjectReleaseIntake
            and fits(approved.authority, r"[a-f0-9]{64}") and callable(read) and callable(query),
            "project_release_catalog_writer_unbound")
    proof = monitored_project_release(approved.controller, run_id, attempt, read=read, writer_evidence=True)
    require(type(proof) is VerifiedProjectReleaseArtifacts and fits(proof.role_zip_sha256, r"[a-f0-9]{64}"),
            "project_release_catalog_artifact_unbound")
    rows = []
    for raw in proof.descriptors:
        d = decode(raw.encode("ascii"))
        digest = sha256(raw.encode("ascii"))
        fields = [d["profile"], d["platform"], d["bundle_id"], d["build"], d["source_sha"],
                  d["signed_artifact_sha256"], d["signed_executable_sha256"]]
        family = sha256(canonical([*fields, d.get("extension_executable_sha256")]))
        provenance = sha256(canonical([REPOSITORY_ID, approved.controller.controller_path,
                                       approved.controller.release_policy.environment, str(run_id), str(attempt),
                                       str(proof.role_id), proof.role_zip_sha256, digest]))
        rows.append(dict(zip(("profile", "platform", "bundle", "build", "source", "artifact", "executable"), fields))
                    | {"family": family, "descriptor": raw, "descriptor_digest": digest,
                       "expires_at": d["expires_at_ms"], "provenance_digest": provenance})
    by_role = {(d["profile"], d["platform"], d["bundle"], d["build"]) for d in rows}
    require(1 <= len(rows) == len(by_role) <= 5, "invalid_project_release_catalog_batch")
    expected = sorted(row["descriptor_digest"] for row in rows)
    received = query(_WRITE, [canonical(rows).decode("ascii"), approved.authority, len(rows)])
    require(type(received) is list and all(type(row) is dict and set(row) == {"descriptor_digest"}
                                         and fits(row["descriptor_digest"], r"[a-f0-9]{64}") for row in received)
            and sorted(row["descriptor_digest"] for row in received) == expected, "project_release_catalog_batch_not_retained")
    return tuple(expected)
