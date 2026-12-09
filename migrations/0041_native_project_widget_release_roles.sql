-- Opt-in project WidgetKit/Smart Stack releases; no legacy receipt is reclassified.
-- A linked first key must never reauthorize into an unlinked legacy delegation.
CREATE TABLE native_installation_project_widget_roles (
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
 PRIMARY KEY(credential_id,native_operation_id),
 CHECK(
  (profile='ios_widget_testflight' AND platform IN ('ios','ipados') AND target_platform='ios'
   AND parent_bundle='dev.djconnect.ios' AND extension_bundle='dev.djconnect.ios.track-insight-widget'
   AND widget_kind='DJConnectSessionWidget' AND roles_json='["widgetkit"]')
  OR
  (profile='watch_widget_testflight' AND platform='watchos' AND target_platform='watchos'
   AND parent_bundle='dev.djconnect.ios.watch' AND extension_bundle='dev.djconnect.ios.watch.complications'
   AND widget_kind='DJConnectComplication' AND roles_json='["watch_smart_stack"]')
 )
);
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
     AND ((json_extract(k.apple_assertion_policy_json,'$.bundle_version')=b.signed_build)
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

-- The inherited legacy reauthorization transaction is not allowed to consume
-- the project-bound Apple assertion counter on a path that cannot issue a
-- project role. A future project renewal must qualify its own atomic path.
CREATE TRIGGER native_project_widget_no_legacy_counter_advance
BEFORE UPDATE OF apple_counter ON native_installation_first_key
WHEN NEW.apple_counter IS NOT OLD.apple_counter AND EXISTS(
 SELECT 1 FROM native_installation_project_widget_roles b
 WHERE b.credential_id=OLD.credential_id AND b.native_operation_id=OLD.operation_id)
BEGIN
 SELECT RAISE(ABORT, 'project widget role requires project reauthorization');
END;

-- These delegate to the unchanged native revocation scrub trigger. Never
-- affect unlinked legacy targets (or other releases under the same project).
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
