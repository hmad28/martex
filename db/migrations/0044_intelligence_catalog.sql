-- MARTEX Intel: local catalog of official security intelligence (CVE, NVD,
-- GHSA, OSV, vendor advisories, CWE, CISA KEV, reviewed research). This is the
-- net-new backbone of MARTEX; nothing here reaches the ARTEX execution engine.
-- The engine's own tables (assets, tasks, findings, exploration_*) are untouched.
--
-- Three tables, separating the feed from the record from the point-in-time
-- content, so withdrawals and conflicting source claims are kept with provenance
-- rather than silently overwritten:
--   intelligence_sources   one configured feed and its sync state
--   intelligence_records   one logical advisory/concept + its aliases
--   intelligence_revisions immutable, append-only content snapshots per record
--
-- External feed content is untrusted data: it lives in metadata JSONB, never as
-- instructions, and is never executed. Fetched bytes are deduplicated by content
-- hash so an unchanged re-fetch creates no new revision.

-- ---------------------------------------------------------------------
-- intelligence_sources: a configured feed. sync_cursor is the last good
-- checkpoint the fetcher resumes from; a partial/failed refresh must not clear
-- a previously valid cursor (enforced by the fetcher, not this table).
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS intelligence_sources (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('cve','nvd','ghsa','osv','vendor','cwe','kev','research')),
    name         TEXT NOT NULL,
    skey         TEXT NOT NULL UNIQUE,
    url          TEXT NOT NULL DEFAULT '',
    -- trust handling (blueprint 5.1): authoritative vendor/official record vs a
    -- reviewed secondary feed vs quarantined public research pending human review.
    trust        TEXT NOT NULL DEFAULT 'reviewed' CHECK (trust IN ('authoritative','reviewed','quarantine')),
    enabled      BOOLEAN NOT NULL DEFAULT true,
    sync_cursor  TEXT NOT NULL DEFAULT '',
    last_sync_at TIMESTAMPTZ,
    last_status  TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_intelligence_sources_upd ON intelligence_sources;
CREATE TRIGGER trg_intelligence_sources_upd BEFORE UPDATE ON intelligence_sources
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------
-- intelligence_records: one logical record, keyed by its normalized stable id
-- (rkey). aliases holds cross-ecosystem identifiers (CVE/GHSA/OSV) as a JSON
-- array. latest_revision is a monotonic counter bumped by the store; status
-- tracks the record's lifecycle so withdrawals/supersedes are first-class.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS intelligence_records (
    id              BIGSERIAL PRIMARY KEY,
    source_id       BIGINT NOT NULL REFERENCES intelligence_sources(id) ON DELETE CASCADE,
    stable_id       TEXT NOT NULL,
    rkey            TEXT NOT NULL UNIQUE,
    category        TEXT NOT NULL DEFAULT 'advisory' CHECK (category IN ('advisory','weakness','exploited','concept','writeup')),
    aliases         JSONB NOT NULL DEFAULT '[]',
    latest_revision INT NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','withdrawn','superseded')),
    superseded_by   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_intelligence_records_source ON intelligence_records(source_id);
CREATE INDEX IF NOT EXISTS idx_intelligence_records_status ON intelligence_records(status, updated_at DESC);
DROP TRIGGER IF EXISTS trg_intelligence_records_upd ON intelligence_records;
CREATE TRIGGER trg_intelligence_records_upd BEFORE UPDATE ON intelligence_records
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------
-- intelligence_revisions: append-only content snapshots. UNIQUE(record_id,
-- content_hash) makes an unchanged re-fetch a no-op; UNIQUE(record_id, revision)
-- keeps the per-record counter gap-free. source_id records which feed produced
-- this revision, so conflicting claims from different sources each keep a row.
-- metadata is untrusted external content (title, summary, affected/fixed
-- versions, references): data only, never instructions.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS intelligence_revisions (
    id           BIGSERIAL PRIMARY KEY,
    record_id    BIGINT NOT NULL REFERENCES intelligence_records(id) ON DELETE CASCADE,
    source_id    BIGINT NOT NULL REFERENCES intelligence_sources(id) ON DELETE CASCADE,
    revision     INT NOT NULL CHECK (revision > 0),
    content_hash TEXT NOT NULL,
    state        TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','withdrawn','superseded')),
    published_at TIMESTAMPTZ,
    modified_at  TIMESTAMPTZ,
    retrieved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    source_url   TEXT NOT NULL DEFAULT '',
    metadata     JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (record_id, revision),
    UNIQUE (record_id, content_hash)
);
CREATE INDEX IF NOT EXISTS idx_intelligence_revisions_latest ON intelligence_revisions(record_id, revision DESC);
