package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// =====================================================================
// MARTEX Intel catalog layer (intelligence_sources / _records / _revisions).
//
// This store only reads and writes the local intelligence catalog. It holds no
// target, no credential and no execution path: the ARTEX engine never reads
// these tables. External feed content lives in revision metadata as untrusted
// data and is never treated as instructions.
// =====================================================================

// IntelSource is one configured feed and its sync state.
type IntelSource struct {
	ID         int64   `json:"id"`
	Kind       string  `json:"kind"`
	Name       string  `json:"name"`
	SKey       string  `json:"skey"`
	URL        string  `json:"url"`
	Trust      string  `json:"trust"`
	Enabled    bool    `json:"enabled"`
	SyncCursor string  `json:"sync_cursor"`
	LastSyncAt *string `json:"last_sync_at,omitempty"`
	LastStatus string  `json:"last_status"`
	CreatedAt  string  `json:"created_at"`
	UpdatedAt  string  `json:"updated_at"`
}

// IntelRecord is one logical advisory/concept keyed by its normalized stable id.
type IntelRecord struct {
	ID             int64    `json:"id"`
	SourceID       int64    `json:"source_id"`
	StableID       string   `json:"stable_id"`
	RKey           string   `json:"rkey"`
	Category       string   `json:"category"`
	Aliases        []string `json:"aliases"`
	LatestRevision int      `json:"latest_revision"`
	Status         string   `json:"status"`
	SupersededBy   *string  `json:"superseded_by,omitempty"`
	ReviewedAt     *string  `json:"reviewed_at,omitempty"` // nil = pending human review
	CreatedAt      string   `json:"created_at"`
	UpdatedAt      string   `json:"updated_at"`
}

// IntelRevision is one immutable, point-in-time content snapshot of a record.
type IntelRevision struct {
	ID          int64           `json:"id"`
	RecordID    int64           `json:"record_id"`
	SourceID    int64           `json:"source_id"`
	Revision    int             `json:"revision"`
	ContentHash string          `json:"content_hash"`
	State       string          `json:"state"`
	PublishedAt *string         `json:"published_at,omitempty"`
	ModifiedAt  *string         `json:"modified_at,omitempty"`
	RetrievedAt string          `json:"retrieved_at"`
	SourceURL   string          `json:"source_url"`
	Metadata    json.RawMessage `json:"metadata"`
	CreatedAt   string          `json:"created_at"`
}

// IntelStore operates on the intelligence_* tables.
type IntelStore struct{ db *DB }

// Intelligence returns the MARTEX Intel catalog store.
func (d *DB) Intelligence() *IntelStore { return &IntelStore{db: d} }

var (
	ErrIntelSourceNotFound = errors.New("intelligence source not found")
	ErrIntelRecordNotFound = errors.New("intelligence record not found")
)

// normalizeIntelKey folds case and surrounding space so the same identifier
// written two ways deduplicates to one row.
func normalizeIntelKey(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// UpsertSource inserts a feed or returns the existing one with the same kind +
// name, reporting created=false on a repeat. Sync state is never touched here.
func (s *IntelStore) UpsertSource(kind, name, url, trust string) (id int64, created bool, err error) {
	if trust == "" {
		trust = "reviewed"
	}
	skey := kind + ":" + normalizeIntelKey(name)
	err = s.db.QueryRow(`
INSERT INTO intelligence_sources(kind, name, skey, url, trust)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (skey) DO UPDATE SET
    url   = COALESCE(NULLIF(EXCLUDED.url, ''), intelligence_sources.url),
    trust = EXCLUDED.trust,
    updated_at = now()
RETURNING id, (xmax = 0)`, kind, name, skey, url, trust).Scan(&id, &created)
	return
}

// SetSourceSync records the outcome of a refresh: the resume cursor, a status
// word (e.g. "ok"/"partial"/"failed") and the time it completed. A caller that
// had a partial fetch keeps the previous cursor by passing it back unchanged.
func (s *IntelStore) SetSourceSync(id int64, cursor, status string, at time.Time) error {
	res, err := s.db.Exec(`
UPDATE intelligence_sources
SET sync_cursor = $2, last_status = $3, last_sync_at = $4
WHERE id = $1`, id, cursor, status, at.UTC())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrIntelSourceNotFound
	}
	return nil
}

// ListSources returns every configured feed, oldest first.
func (s *IntelStore) ListSources() ([]IntelSource, error) {
	rows, err := s.db.Query(`
SELECT id, kind, name, skey, url, trust, enabled, sync_cursor, last_sync_at, last_status, created_at, updated_at
FROM intelligence_sources ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IntelSource
	for rows.Next() {
		var src IntelSource
		var last sql.NullString
		if err := rows.Scan(&src.ID, &src.Kind, &src.Name, &src.SKey, &src.URL, &src.Trust,
			&src.Enabled, &src.SyncCursor, &last, &src.LastStatus, &src.CreatedAt, &src.UpdatedAt); err != nil {
			return nil, err
		}
		if last.Valid {
			src.LastSyncAt = &last.String
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

// GetSource returns a feed by id.
func (s *IntelStore) GetSource(id int64) (*IntelSource, error) {
	var src IntelSource
	var last sql.NullString
	err := s.db.QueryRow(`
SELECT id, kind, name, skey, url, trust, enabled, sync_cursor, last_sync_at, last_status, created_at, updated_at
FROM intelligence_sources WHERE id = $1`, id).Scan(
		&src.ID, &src.Kind, &src.Name, &src.SKey, &src.URL, &src.Trust,
		&src.Enabled, &src.SyncCursor, &last, &src.LastStatus, &src.CreatedAt, &src.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIntelSourceNotFound
	}
	if err != nil {
		return nil, err
	}
	if last.Valid {
		src.LastSyncAt = &last.String
	}
	return &src, nil
}

// querier runs statements on either the connection pool or a transaction, so
// the record/revision SQL can execute standalone or inside a shared tx.
type querier interface {
	QueryRow(string, ...any) *sql.Row
	Exec(string, ...any) (sql.Result, error)
}

// UpsertRecord inserts a record or returns the existing one with the same
// normalized stable id, reporting created=false on a repeat. aliases is merged
// (union) on repeat so a later source can add a cross-ecosystem identifier
// without dropping ones already known.
func (s *IntelStore) UpsertRecord(sourceID int64, stableID, category string, aliases []string) (id int64, created bool, err error) {
	return upsertRecordQ(s.db, sourceID, stableID, category, aliases)
}

func upsertRecordQ(q querier, sourceID int64, stableID, category string, aliases []string) (id int64, created bool, err error) {
	if category == "" {
		category = "advisory"
	}
	if aliases == nil {
		aliases = []string{}
	}
	aliasJSON, err := json.Marshal(aliases)
	if err != nil {
		return 0, false, err
	}
	rkey := normalizeIntelKey(stableID)
	// On conflict, union the alias arrays and dedupe with a JSONB aggregate so
	// repeated syncs accumulate identifiers instead of overwriting them.
	err = q.QueryRow(`
INSERT INTO intelligence_records(source_id, stable_id, rkey, category, aliases)
VALUES ($1, $2, $3, $4, $5::jsonb)
ON CONFLICT (rkey) DO UPDATE SET
    category = EXCLUDED.category,
    aliases = (
        SELECT COALESCE(jsonb_agg(DISTINCT a), '[]'::jsonb)
        FROM jsonb_array_elements(intelligence_records.aliases || EXCLUDED.aliases) a
    ),
    updated_at = now()
RETURNING id, (xmax = 0)`, sourceID, stableID, rkey, category, string(aliasJSON)).Scan(&id, &created)
	return
}

// AddRevision appends a content snapshot for a record in its own transaction
// (see addRevisionQ for the content-dedup and counter logic).
func (s *IntelStore) AddRevision(recordID, sourceID int64, contentHash, state string, published, modified *time.Time, sourceURL string, metadata json.RawMessage) (revID int64, revision int, created bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit
	revID, revision, created, err = addRevisionQ(tx, recordID, sourceID, contentHash, state, published, modified, sourceURL, metadata)
	if err != nil {
		return 0, 0, false, err
	}
	return revID, revision, created, tx.Commit()
}

// IngestRecordRevision upserts a record and appends a content revision in ONE
// transaction: an advisory either fully lands (record + its revision) or not at
// all, so a failure or crash mid-write never leaves a record without a revision.
// This is the staged-write path the feed ingesters use.
func (s *IntelStore) IngestRecordRevision(sourceID int64, stableID, category string, aliases []string, contentHash, state string, published, modified *time.Time, sourceURL string, metadata json.RawMessage) (recordID int64, revision int, created bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit
	recordID, _, err = upsertRecordQ(tx, sourceID, stableID, category, aliases)
	if err != nil {
		return 0, 0, false, err
	}
	_, revision, created, err = addRevisionQ(tx, recordID, sourceID, contentHash, state, published, modified, sourceURL, metadata)
	if err != nil {
		return 0, 0, false, err
	}
	return recordID, revision, created, tx.Commit()
}

// addRevisionQ runs the content-dedup, append and record-bump on q (a tx or the
// pool). It opens no transaction itself: the caller owns the tx boundary, so a
// record upsert and its revision can commit together. It is idempotent on
// content — a matching content_hash returns the existing revision and writes
// nothing — otherwise it writes the next revision, bumps latest_revision and
// mirrors the revision state onto the record's status.
//
// shortcut: revision = MAX+1 computed in-line; a concurrent writer for the same
// record would hit UNIQUE(record_id, revision) and fail. Fine for the single
// sequential fetcher per source; revisit if sources ever write a record
// concurrently.
func addRevisionQ(q querier, recordID, sourceID int64, contentHash, state string, published, modified *time.Time, sourceURL string, metadata json.RawMessage) (revID int64, revision int, created bool, err error) {
	if state == "" {
		state = "active"
	}
	if len(metadata) == 0 {
		metadata = json.RawMessage("{}")
	}
	// Unchanged content: return the existing revision, write nothing.
	err = q.QueryRow(`SELECT id, revision FROM intelligence_revisions WHERE record_id = $1 AND content_hash = $2`,
		recordID, contentHash).Scan(&revID, &revision)
	if err == nil {
		return revID, revision, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, err
	}
	if err = q.QueryRow(`SELECT COALESCE(MAX(revision), 0) + 1 FROM intelligence_revisions WHERE record_id = $1`,
		recordID).Scan(&revision); err != nil {
		return 0, 0, false, err
	}
	if err = q.QueryRow(`
INSERT INTO intelligence_revisions(record_id, source_id, revision, content_hash, state, published_at, modified_at, source_url, metadata)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
RETURNING id`, recordID, sourceID, revision, contentHash, state,
		utcPtr(published), utcPtr(modified), sourceURL, string(metadata)).Scan(&revID); err != nil {
		return 0, 0, false, err
	}
	res, err := q.Exec(`UPDATE intelligence_records SET latest_revision = $2, status = $3, updated_at = now() WHERE id = $1`,
		recordID, revision, state)
	if err != nil {
		return 0, 0, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, 0, false, ErrIntelRecordNotFound
	}
	return revID, revision, true, nil
}

// MarkWithdrawn flags a record (and its latest revision) as withdrawn by the
// source. Content snapshots are kept; only the lifecycle status changes.
func (s *IntelStore) MarkWithdrawn(stableID string) error {
	return s.setRecordStatus(stableID, "withdrawn", nil)
}

// SetReviewed promotes a record out of pending review by stamping reviewed_at.
// Keyed by numeric record id (the browse list's stable handle; a write-up's
// stable id can be a URL, unsafe in a path). Returns ErrIntelRecordNotFound when
// no such record exists.
//
// shortcut: one-way promotion (no un-review); add a clear path if operators need
// to send a record back to pending.
func (s *IntelStore) SetReviewed(id int64) error {
	res, err := s.db.Exec(
		`UPDATE intelligence_records SET reviewed_at = now(), updated_at = now() WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrIntelRecordNotFound
	}
	return nil
}

// MarkSuperseded flags a record as superseded, recording the stable id that
// replaces it.
func (s *IntelStore) MarkSuperseded(stableID, by string) error {
	return s.setRecordStatus(stableID, "superseded", &by)
}

func (s *IntelStore) setRecordStatus(stableID, status string, by *string) error {
	res, err := s.db.Exec(`
UPDATE intelligence_records
SET status = $2, superseded_by = $3, updated_at = now()
WHERE rkey = $1`, normalizeIntelKey(stableID), status, by)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrIntelRecordNotFound
	}
	return nil
}

const intelRecordCols = `id, source_id, stable_id, rkey, category, aliases, latest_revision, status, superseded_by, reviewed_at, created_at, updated_at`

// scanIntelRecord reads one record row (in intelRecordCols order). It works for
// both *sql.Row and *sql.Rows, so GetRecord and FindByAlias share one decode.
func scanIntelRecord(sc interface{ Scan(...any) error }) (IntelRecord, error) {
	var r IntelRecord
	var aliasJSON []byte
	var superseded, reviewed sql.NullString
	if err := sc.Scan(&r.ID, &r.SourceID, &r.StableID, &r.RKey, &r.Category, &aliasJSON,
		&r.LatestRevision, &r.Status, &superseded, &reviewed, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return r, err
	}
	if err := json.Unmarshal(aliasJSON, &r.Aliases); err != nil {
		return r, err
	}
	if superseded.Valid {
		r.SupersededBy = &superseded.String
	}
	if reviewed.Valid {
		r.ReviewedAt = &reviewed.String
	}
	return r, nil
}

// GetRecord returns a record by its stable id.
func (s *IntelStore) GetRecord(stableID string) (*IntelRecord, error) {
	r, err := scanIntelRecord(s.db.QueryRow(
		`SELECT `+intelRecordCols+` FROM intelligence_records WHERE rkey = $1`,
		normalizeIntelKey(stableID)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIntelRecordNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// FindByAlias resolves any identifier — a record's own stable id or a
// cross-ecosystem alias it carries (CVE/GHSA/OSV/…) — to every record that
// carries it, case-insensitively. Records are kept per-advisory, not merged, so
// one alias can resolve to several records (e.g. two GHSAs that both list one
// CVE); all matches are returned, lowest id first. Empty on no match.
//
// shortcut: alias membership scans each row's JSONB array (case-insensitive) so
// no GIN index applies. Fine for a modest catalog; add a normalized alias index
// if alias lookups get hot.
func (s *IntelStore) FindByAlias(identifier string) ([]IntelRecord, error) {
	key := normalizeIntelKey(identifier)
	if key == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT `+intelRecordCols+`
FROM intelligence_records
WHERE rkey = $1
   OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(aliases) a WHERE lower(a) = $1)
ORDER BY id`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IntelRecord
	for rows.Next() {
		r, err := scanIntelRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// IntelRecordSummary is a catalog record plus its source kind and the latest
// revision's provenance and metadata, so the browse list can show a title
// without a follow-up query per record. Metadata is untrusted feed/research
// content: data for display, never instructions.
type IntelRecordSummary struct {
	IntelRecord
	SourceKind  string          `json:"source_kind"`
	SourceURL   string          `json:"source_url"`
	RetrievedAt *string         `json:"retrieved_at,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
}

// ListRecords returns catalog records newest-first, optionally filtered by exact
// category and by a case-insensitive substring of the stable id or any alias.
// limit is clamped to [1,200] (default 50); offset is floored at 0. Each row
// carries its source kind and latest-revision metadata via a single join, so
// the caller renders titles without a query per record.
func (s *IntelStore) ListRecords(category, query string, pendingOnly bool, limit, offset int) ([]IntelRecordSummary, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	conds := []string{"TRUE"}
	args := []any{}
	if category != "" {
		args = append(args, category)
		conds = append(conds, fmt.Sprintf("r.category = $%d", len(args)))
	}
	if pendingOnly {
		conds = append(conds, "r.reviewed_at IS NULL")
	}
	// rkey is stored normalized (lowercased), so a lowercased pattern matches it
	// directly; aliases keep original case and are lowered per-element.
	if q := normalizeIntelKey(query); q != "" {
		args = append(args, "%"+q+"%")
		conds = append(conds, fmt.Sprintf(
			"(r.rkey LIKE $%d OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(r.aliases) a WHERE lower(a) LIKE $%d))",
			len(args), len(args)))
	}
	args = append(args, limit, offset)
	rows, err := s.db.Query(`
SELECT r.id, r.source_id, r.stable_id, r.rkey, r.category, r.aliases, r.latest_revision,
       r.status, r.superseded_by, r.reviewed_at, r.created_at, r.updated_at,
       src.kind, rev.source_url, rev.retrieved_at, rev.metadata
FROM intelligence_records r
JOIN intelligence_sources src ON src.id = r.source_id
LEFT JOIN intelligence_revisions rev ON rev.record_id = r.id AND rev.revision = r.latest_revision
WHERE `+strings.Join(conds, " AND ")+`
ORDER BY r.updated_at DESC, r.id DESC
LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IntelRecordSummary
	for rows.Next() {
		var it IntelRecordSummary
		var aliasJSON, meta []byte
		var superseded, reviewed, srcURL, retrieved sql.NullString
		if err := rows.Scan(&it.ID, &it.SourceID, &it.StableID, &it.RKey, &it.Category, &aliasJSON,
			&it.LatestRevision, &it.Status, &superseded, &reviewed, &it.CreatedAt, &it.UpdatedAt,
			&it.SourceKind, &srcURL, &retrieved, &meta); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(aliasJSON, &it.Aliases); err != nil {
			return nil, err
		}
		if superseded.Valid {
			it.SupersededBy = &superseded.String
		}
		if reviewed.Valid {
			it.ReviewedAt = &reviewed.String
		}
		it.SourceURL = srcURL.String
		if retrieved.Valid {
			it.RetrievedAt = &retrieved.String
		}
		if len(meta) > 0 {
			it.Metadata = json.RawMessage(meta)
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// GetLatestRevision returns the highest-numbered revision of a record, or
// ErrIntelRecordNotFound when the record has no revisions yet.
func (s *IntelStore) GetLatestRevision(recordID int64) (*IntelRevision, error) {
	var rev IntelRevision
	var pub, mod sql.NullString
	var meta []byte
	err := s.db.QueryRow(`
SELECT id, record_id, source_id, revision, content_hash, state, published_at, modified_at, retrieved_at, source_url, metadata, created_at
FROM intelligence_revisions WHERE record_id = $1 ORDER BY revision DESC LIMIT 1`, recordID).Scan(
		&rev.ID, &rev.RecordID, &rev.SourceID, &rev.Revision, &rev.ContentHash, &rev.State,
		&pub, &mod, &rev.RetrievedAt, &rev.SourceURL, &meta, &rev.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIntelRecordNotFound
	}
	if err != nil {
		return nil, err
	}
	if pub.Valid {
		rev.PublishedAt = &pub.String
	}
	if mod.Valid {
		rev.ModifiedAt = &mod.String
	}
	rev.Metadata = json.RawMessage(meta)
	return &rev, nil
}

// utcPtr normalizes an optional timestamp to UTC for storage, leaving nil as nil.
func utcPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return u
}
