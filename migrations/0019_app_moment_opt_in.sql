-- Explicit app Moment opt-in starts with the next authenticated registration.
-- Existing rows have no verified opt-in time or incarnation to backfill.
ALTER TABLE registrations ADD COLUMN moment_opt_in_id TEXT;
ALTER TABLE registrations ADD COLUMN moment_opt_in_at_ms INTEGER
  CHECK (moment_opt_in_at_ms IS NULL OR moment_opt_in_at_ms > 0);
