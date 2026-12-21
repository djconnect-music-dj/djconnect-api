-- Keep immutable historical receipts while permitting one current key per pair.
DROP INDEX native_installation_one_key_per_pair;
CREATE UNIQUE INDEX native_installation_one_key_per_pair
    ON native_installation_first_key(credential_id, pair_binding) WHERE receipt IS NOT NULL AND retired = 0;

-- The verified new receipt and predecessor retirement are one SQL statement.
-- The existing key retirement trigger revokes the predecessor's surface roles.
CREATE TRIGGER native_installation_retire_expired_first_key
BEFORE UPDATE OF receipt ON native_installation_first_key
WHEN OLD.receipt IS NULL AND NEW.receipt IS NOT NULL AND NEW.retired = 0
BEGIN
    UPDATE native_installation_first_key SET retired = 1
    WHERE credential_id = NEW.credential_id AND pair_binding = NEW.pair_binding
      AND policy_id = NEW.policy_id AND operation_id <> NEW.operation_id
      AND receipt IS NOT NULL AND retired = 0
      AND json_extract(original_request, '$.pairing_generation') = json_extract(NEW.original_request, '$.pairing_generation')
      AND json_extract(original_request, '$.owner_binding') = json_extract(NEW.original_request, '$.owner_binding')
      AND json_extract(original_request, '$.device_binding') = json_extract(NEW.original_request, '$.device_binding')
      AND json_extract(original_request, '$.core_key_thumbprint') = json_extract(NEW.original_request, '$.core_key_thumbprint')
      AND typeof(apple_evidence_expires_at_ms) = 'integer' AND apple_evidence_expires_at_ms > 0
      AND typeof(apple_status_expires_at_ms) = 'integer' AND apple_status_expires_at_ms > 0
      AND min(apple_evidence_expires_at_ms, apple_status_expires_at_ms) <= CAST(unixepoch('subsec') * 1000 AS INTEGER);
END;
