-- Add the development iPhone, iPad and Watch extensions with a separate signed role.
-- Preserve all previously bound rows and rebind only the exact dependent
-- views/triggers. No initial rows, provider changes, or release activation.
DROP TRIGGER native_project_widget_no_legacy_counter_advance;
DROP TRIGGER native_project_widget_authority_revoked;
DROP TRIGGER native_project_widget_release_retired;
DROP TRIGGER native_project_widget_atomic_reauth_finalize;
DROP VIEW surface_push_live_capabilities;
DROP VIEW native_installation_live_delegations;

CREATE TABLE native_project_widget_realm_successor (
 credential_id TEXT NOT NULL,
 native_operation_id TEXT NOT NULL,
 delegation_id TEXT NOT NULL UNIQUE,
 enrol_operation_id TEXT NOT NULL,
 scope_digest TEXT NOT NULL,
 authority TEXT NOT NULL CHECK(length(authority)=64),
 descriptor_digest TEXT NOT NULL CHECK(length(descriptor_digest)=64),
 signed_build TEXT NOT NULL,
 profile TEXT NOT NULL,
 platform TEXT NOT NULL,
 target_platform TEXT NOT NULL,
 parent_bundle TEXT NOT NULL,
 extension_bundle TEXT NOT NULL,
 widget_kind TEXT NOT NULL,
 roles_json TEXT NOT NULL,
 generation INTEGER NOT NULL DEFAULT 0 CHECK(generation>=0),
 PRIMARY KEY(credential_id,native_operation_id),
 CHECK(
  (profile='macos_widget_internal' AND platform='macos' AND target_platform='macos'
   AND parent_bundle='dev.djconnect.mac' AND extension_bundle='dev.djconnect.mac.track-insight-widget'
   AND widget_kind='DJConnectSessionWidget' AND roles_json='["widgetkit"]')
  OR
  (profile IN ('ios_widget_testflight','ios_widget_internal') AND platform IN ('ios','ipados') AND target_platform='ios'
   AND parent_bundle='dev.djconnect.ios' AND extension_bundle='dev.djconnect.ios.track-insight-widget'
   AND widget_kind='DJConnectSessionWidget' AND roles_json='["widgetkit"]')
  OR
  (profile IN ('watch_widget_testflight','watch_widget_internal') AND platform='watchos' AND target_platform='watchos'
   AND parent_bundle='dev.djconnect.ios.watch' AND extension_bundle='dev.djconnect.ios.watch.complications'
   AND widget_kind='DJConnectComplication' AND roles_json='["watch_smart_stack"]')
 )
);
INSERT INTO native_project_widget_realm_successor (credential_id,native_operation_id,delegation_id,enrol_operation_id,scope_digest,authority,descriptor_digest,signed_build,profile,platform,target_platform,parent_bundle,extension_bundle,widget_kind,roles_json,generation)
 SELECT credential_id,native_operation_id,delegation_id,enrol_operation_id,scope_digest,authority,descriptor_digest,signed_build,profile,platform,target_platform,parent_bundle,extension_bundle,widget_kind,roles_json,generation FROM native_installation_project_widget_roles;
DROP TABLE native_installation_project_widget_roles;
ALTER TABLE native_project_widget_realm_successor RENAME TO native_installation_project_widget_roles;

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
      AND (((b.profile='macos_widget_internal')
        AND ((json_extract(k.apple_assertion_policy_json,'$.launch_validation_category_b64')='AwAAAA==')
         AND ((json_extract(k.apple_assertion_policy_json,'$.verified_app_attest_environment')='production')
          AND ((json_extract(q.descriptor,'$.apns_environment')='sandbox')
           AND (json_extract(q.descriptor,'$.app_attest_signing_shape')='mac_cdhash_no_environment')))))
       OR ((b.profile IN ('ios_widget_internal','watch_widget_internal'))
        AND ((json_extract(k.apple_assertion_policy_json,'$.launch_validation_category_b64')='AwAAAA==')
         AND ((json_type(k.apple_assertion_policy_json,'$.verified_app_attest_environment') IS NULL)
          AND ((json_extract(q.descriptor,'$.apns_environment')='sandbox')
           AND (json_extract(q.descriptor,'$.app_attest_signing_shape')='development')))))
       OR ((b.profile IN ('ios_widget_testflight','watch_widget_testflight'))
        AND ((json_extract(k.apple_assertion_policy_json,'$.launch_validation_category_b64')='AgAAAA==')
         AND ((json_type(k.apple_assertion_policy_json,'$.verified_app_attest_environment') IS NULL)
          AND (json_extract(q.descriptor,'$.apns_environment')='production'))))))))
    AND ((((json_extract(q.descriptor,'$.app_attest_environment')=CASE WHEN b.profile IN ('ios_widget_internal','watch_widget_internal') THEN 'development' ELSE 'production' END)
     AND (json_extract(q.descriptor,'$.extension_bundle_id')=b.extension_bundle))
     AND ((json_extract(q.descriptor,'$.roles')=b.roles_json)
      AND ((json_extract(d.policy_json,'$.token_role')='widget')
       AND (json_extract(d.policy_json,'$.apns_environment')=json_extract(q.descriptor,'$.apns_environment')))))
     AND (((json_extract(d.policy_json,'$.platform')=b.target_platform)
      AND ((json_extract(d.policy_json,'$.target.app_bundle_id')=b.parent_bundle)
       AND (json_extract(d.policy_json,'$.target.extension_bundle_id')=b.extension_bundle)))
      AND ((json_extract(d.policy_json,'$.target.widget_kind')=b.widget_kind)
       AND ((NOT EXISTS(SELECT 1 FROM apple_project_push_release_revoked_authorities revoked WHERE revoked.authority=q.authority))
        AND (NOT EXISTS(SELECT 1 FROM apple_project_push_releases other WHERE other.authority=q.authority
      AND other.profile=q.profile AND other.bundle=q.bundle AND other.build=q.build
      AND other.retired=0 AND other.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
      AND ((other.platform=q.platform AND other.family<>q.family)
       OR (q.profile IN ('ios_widget_testflight','ios_widget_internal') AND other.platform IN ('ios','ipados') AND
        (other.source<>q.source OR other.artifact<>q.artifact OR other.executable<>q.executable
         OR json_extract(other.descriptor,'$.extension_executable_sha256') IS NOT json_extract(q.descriptor,'$.extension_executable_sha256')))))))))))
  )
 );

CREATE VIEW surface_push_live_capabilities AS
 SELECT c.* FROM surface_push_capabilities c JOIN surface_push_delegations d ON
 c.delegation_id=d.id AND c.delegation_revision=d.revision AND d.revoked_at IS NULL AND
 c.revoked_at IS NULL AND c.expires_at<=d.expires_at AND
 c.install_id=d.install_id AND c.device_binding=d.device_binding AND c.owner_binding=d.owner_binding AND
 c.binding_id=d.binding_id AND c.grant_binding=d.grant_binding AND c.source_binding=d.source_binding AND c.scope_digest=d.scope_digest AND
 c.role=json_extract(d.policy_json,'$.token_role') AND c.platform=json_extract(d.policy_json,'$.platform') AND
 c.environment=json_extract(d.policy_json,'$.apns_environment') AND
 c.parent_bundle=json_extract(d.policy_json,'$.target.app_bundle_id') AND
 c.extension_bundle=COALESCE(json_extract(d.policy_json,'$.target.extension_bundle_id'),'') AND
 c.widget_kind=COALESCE(json_extract(d.policy_json,'$.target.widget_kind'),'') AND
 c.attributes_type=COALESCE(json_extract(d.policy_json,'$.target.attributes_type'),'') AND
 c.activity_profile=COALESCE(json_extract(d.policy_json,'$.activity_profile'),'') AND
 c.external_content_allowed=json_extract(d.policy_json,'$.external_content_allowed') AND
 c.max_operations<=json_extract(d.policy_json,'$.max_operations') AND
 c.max_events<=json_extract(d.policy_json,'$.max_events')
 AND (NOT EXISTS(SELECT 1 FROM native_installation_surface_bindings n WHERE n.delegation_id=d.id)
  OR EXISTS(SELECT 1 FROM native_installation_live_delegations n WHERE n.id=d.id));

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

CREATE TRIGGER native_project_widget_authority_revoked
AFTER INSERT ON apple_project_push_release_revoked_authorities
BEGIN
 UPDATE surface_push_delegations SET revoked_at=COALESCE(revoked_at,CAST(unixepoch('subsec')*1000 AS INTEGER))
 WHERE id IN (SELECT b.delegation_id FROM native_installation_project_widget_roles b WHERE b.authority=NEW.authority);
END;
CREATE TRIGGER native_project_widget_release_retired
AFTER UPDATE OF retired ON apple_project_push_releases WHEN NEW.retired=1 AND OLD.retired<>1
BEGIN
 UPDATE surface_push_delegations SET revoked_at=COALESCE(revoked_at,CAST(unixepoch('subsec')*1000 AS INTEGER))
 WHERE id IN (SELECT b.delegation_id FROM native_installation_project_widget_roles b
   WHERE b.authority=NEW.authority AND b.descriptor_digest=NEW.descriptor_digest);
END;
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
