-- MARTEX Intel: per-record human review. Records from a quarantined source
-- (e.g. community write-ups, blueprint 5.1) are untrusted until a human reviews
-- them. reviewed_at is NULL while a record is pending and set to the review time
-- once an operator promotes it. Source-level trust is coarse (whole feed);
-- this column is the per-record promotion the catalog browse acts on.
ALTER TABLE intelligence_records ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;
