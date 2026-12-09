-- Generic rotating role custody, not a new release or key root of trust.
-- All data and effects remain unchanged until a project-bound assertion wins.
ALTER TABLE native_installation_role_challenges ADD COLUMN project_claim_json TEXT;
ALTER TABLE native_installation_project_widget_roles ADD COLUMN generation INTEGER NOT NULL DEFAULT 0 CHECK(generation>=0);
CREATE TABLE native_project_widget_rotation_commits (
 delegation_id TEXT PRIMARY KEY,
 prior_delegation_id TEXT NOT NULL UNIQUE,
 credential_id TEXT NOT NULL,
 native_operation_id TEXT NOT NULL,
 authority TEXT NOT NULL,
 descriptor_digest TEXT NOT NULL,
 signed_build TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>0),
 apple_counter INTEGER NOT NULL CHECK(apple_counter>0),
 apple_counter_claim TEXT NOT NULL UNIQUE,
 committed INTEGER NOT NULL CHECK(committed=1)
);

DROP TRIGGER native_project_widget_no_legacy_counter_advance;
CREATE TRIGGER native_project_widget_no_legacy_counter_advance
BEFORE UPDATE OF apple_counter ON native_installation_first_key
WHEN NEW.apple_counter IS NOT OLD.apple_counter AND EXISTS(
 SELECT 1 FROM native_installation_project_widget_roles b
 WHERE b.credential_id=OLD.credential_id AND b.native_operation_id=OLD.operation_id
  AND NOT EXISTS(SELECT 1 FROM native_installation_role_challenges c
    WHERE c.claim_id=NEW.apple_counter_claim AND c.outcome='verifying'
     AND c.credential_id=b.credential_id AND c.native_operation_id=b.native_operation_id
     AND c.expires_at_ms>CAST(unixepoch('subsec')*1000 AS INTEGER)
     AND json_extract(c.project_claim_json,'$.authority')=b.authority
     AND json_extract(c.project_claim_json,'$.prior_delegation_id')=b.delegation_id
     AND json_extract(c.project_claim_json,'$.prior_descriptor_digest')=b.descriptor_digest
     AND json_extract(c.project_claim_json,'$.prior_generation')=b.generation
     AND json_extract(c.project_claim_json,'$.platform')=b.platform)
)
BEGIN
 SELECT RAISE(ABORT, 'project widget role requires exact project assertion claim');
END;

DROP VIEW native_installation_live_delegations;
CREATE VIEW native_installation_live_delegations AS
 SELECT d.* FROM surface_push_delegations d
 JOIN native_installation_surface_bindings n ON n.delegation_id=d.id AND n.scope_digest=d.scope_digest
 JOIN install_tokens i ON i.id=n.credential_id AND i.token_hash=n.credential_hash
  AND i.ha_install_id=n.ha_install_id AND i.disabled=0
 JOIN native_installation_first_key k ON k.credential_id=n.credential_id
  AND k.operation_id=n.native_operation_id AND k.receipt=n.native_receipt_json AND k.retired=0
 JOIN native_installation_pair_publications p ON p.credential_id=n.credential_id
  AND p.operation_id=n.publication_operation_id AND p.pair_binding=n.pair_binding
  AND p.consent_revision=n.consent_revision
  AND json_extract(k.original_request,'$.pairing_generation')=p.pairing_generation
  AND json_extract(k.original_request,'$.pair_binding')=p.pair_binding
  AND json_extract(k.original_request,'$.owner_binding')=p.owner_binding
  AND json_extract(k.original_request,'$.device_binding')=p.device_binding
  AND json_extract(k.original_request,'$.core_key_thumbprint')=p.core_key_thumbprint
 WHERE d.revoked_at IS NULL AND d.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM native_installation_key_retirements r
  WHERE r.credential_id=n.credential_id AND r.pair_binding=n.pair_binding)
 AND NOT EXISTS(SELECT 1 FROM native_installation_consent_withdrawals w
  WHERE w.credential_id=n.credential_id AND w.pair_binding=n.pair_binding AND w.through_revision>=n.consent_revision)
 AND (
  NOT EXISTS(SELECT 1 FROM native_installation_project_widget_roles prior
   WHERE prior.credential_id=k.credential_id AND prior.native_operation_id=k.operation_id)
  OR EXISTS(SELECT 1 FROM native_installation_project_widget_roles b
   JOIN apple_project_push_releases q ON q.authority=b.authority AND q.descriptor_digest=b.descriptor_digest
   WHERE (((((b.delegation_id=d.id AND b.credential_id=k.credential_id AND b.native_operation_id=k.operation_id)
    AND (b.enrol_operation_id=d.enrol_operation_id AND b.scope_digest=d.scope_digest))
    AND ((q.profile=b.profile AND q.platform=b.platform AND q.bundle=b.parent_bundle AND q.build=b.signed_build)
     AND ((q.retired=0 AND q.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND d.expires_at<=q.expires_at)
      AND (k.apple_evidence_expires_at_ms>CAST(unixepoch('subsec')*1000 AS INTEGER)))))
    AND (((k.apple_status_expires_at_ms>CAST(unixepoch('subsec')*1000 AS INTEGER))
     AND (json_extract(k.apple_assertion_policy_json,'$.app_identifier')=('ZEML4LPXH4.'||b.parent_bundle)))
     AND ((((b.generation=0) AND (json_extract(k.apple_assertion_policy_json,'$.bundle_version')=b.signed_build))
       OR EXISTS(SELECT 1 FROM native_project_widget_rotation_commits c
         WHERE c.delegation_id=b.delegation_id AND c.credential_id=b.credential_id
          AND c.native_operation_id=b.native_operation_id AND c.authority=b.authority
          AND c.descriptor_digest=b.descriptor_digest AND c.signed_build=b.signed_build AND c.generation=b.generation
          AND c.committed=1 AND c.apple_counter=k.apple_counter AND c.apple_counter_claim=k.apple_counter_claim))
      AND ((json_extract(k.apple_assertion_policy_json,'$.launch_validation_category_b64')='AgAAAA==')
       AND (json_extract(q.descriptor,'$.apns_environment')='production')))))
    AND ((((json_extract(q.descriptor,'$.app_attest_environment')='production')
     AND (json_extract(q.descriptor,'$.extension_bundle_id')=b.extension_bundle))
     AND ((json_extract(q.descriptor,'$.roles')=b.roles_json)
      AND ((json_extract(d.policy_json,'$.token_role')='widget')
       AND (json_extract(d.policy_json,'$.apns_environment')='production'))))
     AND (((json_extract(d.policy_json,'$.platform')=b.target_platform)
      AND ((json_extract(d.policy_json,'$.target.app_bundle_id')=b.parent_bundle)
       AND (json_extract(d.policy_json,'$.target.extension_bundle_id')=b.extension_bundle)))
      AND ((json_extract(d.policy_json,'$.target.widget_kind')=b.widget_kind)
       AND ((NOT EXISTS(SELECT 1 FROM apple_project_push_release_revoked_authorities revoked WHERE revoked.authority=q.authority))
        AND (NOT EXISTS(SELECT 1 FROM apple_project_push_releases other WHERE other.authority=q.authority
      AND other.profile=q.profile AND other.bundle=q.bundle AND other.build=q.build
      AND other.retired=0 AND other.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
      AND ((other.platform=q.platform AND other.family<>q.family)
       OR (q.profile='ios_widget_testflight' AND other.platform IN ('ios','ipados') AND
        (other.source<>q.source OR other.artifact<>q.artifact OR other.executable<>q.executable
         OR json_extract(other.descriptor,'$.extension_executable_sha256') IS NOT json_extract(q.descriptor,'$.extension_executable_sha256')))))))))))
  )
 );

-- The commit guard is checked by the final statement in the same D1 batch.
-- Any failed CAS/admission aborts and rolls back both the counter and old role.
CREATE TRIGGER native_project_widget_atomic_reauth_finalize
BEFORE UPDATE OF outcome ON native_installation_role_challenges
WHEN OLD.outcome='verifying' AND NEW.outcome='enrolled' AND NEW.project_claim_json IS NOT NULL
BEGIN
 SELECT RAISE(ABORT,'project widget reauthorization must commit one live successor') WHERE NOT EXISTS(
  SELECT 1 FROM native_project_widget_rotation_commits c
   JOIN native_installation_project_widget_roles b ON b.delegation_id=c.delegation_id AND b.credential_id=c.credential_id
    AND b.native_operation_id=c.native_operation_id AND b.authority=c.authority
    AND b.descriptor_digest=c.descriptor_digest AND b.signed_build=c.signed_build AND b.generation=c.generation
   JOIN surface_push_delegations old ON old.id=c.prior_delegation_id AND old.revoked_at IS NOT NULL
   JOIN native_installation_live_delegations n ON n.id=c.delegation_id
   WHERE c.apple_counter_claim=NEW.claim_id AND c.credential_id=NEW.credential_id
     AND c.native_operation_id=NEW.native_operation_id
     AND c.descriptor_digest=json_extract(NEW.project_claim_json,'$.descriptor_digest')
     AND c.delegation_id=json_extract(NEW.ack_json,'$.delegation_id')
     AND c.generation=json_extract(NEW.project_claim_json,'$.prior_generation')+1
     AND NOT EXISTS(SELECT 1 FROM surface_push_targets t JOIN surface_push_capabilities cap ON cap.id=t.capability_id
      WHERE cap.delegation_id=c.prior_delegation_id AND (t.state<>'revoked' OR t.ciphertext IS NOT NULL OR t.nonce IS NOT NULL))
 );
END;
