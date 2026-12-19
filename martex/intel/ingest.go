package intel

import (
	"context"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Ingester fetches OSV advisories and writes them to the catalog under one
// configured source. It performs no target interaction.
type Ingester struct {
	Client   *OSVClient
	Store    *db.IntelStore
	SourceID int64
}

// SyncResult summarizes one ingest run for the source-health view.
type SyncResult struct {
	Fetched   int      `json:"fetched"`
	Created   int      `json:"created"`   // a new revision was written (new record or changed content)
	Unchanged int      `json:"unchanged"` // content hash already current on the record
	Failed    int      `json:"failed"`
	Errors    []string `json:"errors,omitempty"`
	Cursor    string   `json:"cursor"` // newest OSV `modified` timestamp observed this run
}

// IngestOne fetches and stores a single advisory. created reports whether a new
// revision was written (false means the content was already current). modified
// is the advisory's OSV `modified` timestamp, used as the sync high-water mark.
func (ig *Ingester) IngestOne(ctx context.Context, id string) (created bool, modified string, err error) {
	rec, err := ig.Client.FetchVuln(ctx, id)
	if err != nil {
		return false, "", err
	}
	recID, _, err := ig.Store.UpsertRecord(ig.SourceID, rec.ID, "advisory", rec.Aliases)
	if err != nil {
		return false, "", err
	}
	// AddRevision mirrors the revision state onto the record, so a withdrawal
	// (content changes, new revision) also flips the record status.
	_, _, created, err = ig.Store.AddRevision(
		recID, ig.SourceID, rec.ContentHash(), rec.State(),
		parseOSVTime(rec.Published), parseOSVTime(rec.Modified),
		ig.Client.VulnURL(rec.ID), rec.Canonical)
	if err != nil {
		return false, "", err
	}
	return created, rec.Modified, nil
}

// Sync ingests each id in order, then records the run outcome on the source. A
// run with some failures is "partial" and still records progress; a run that
// advances nothing keeps the source's previous cursor rather than clobbering it.
func (ig *Ingester) Sync(ctx context.Context, ids []string) (SyncResult, error) {
	var res SyncResult
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		created, modified, err := ig.IngestOne(ctx, id)
		res.Fetched++
		switch {
		case err != nil:
			res.Failed++
			res.Errors = append(res.Errors, id+": "+err.Error())
		case created:
			res.Created++
		default:
			res.Unchanged++
		}
		// shortcut: OSV `modified` is RFC3339 UTC (…Z), so lexicographic max is
		// chronological max. Revisit if a feed emits offset timestamps.
		if modified > res.Cursor {
			res.Cursor = modified
		}
	}

	// Never overwrite a good checkpoint with empty on a run that advanced
	// nothing (e.g. every fetch failed): keep the source's last cursor.
	cursor := res.Cursor
	if cursor == "" {
		if src, err := ig.Store.GetSource(ig.SourceID); err == nil {
			cursor = src.SyncCursor
		}
	}
	if err := ig.Store.SetSourceSync(ig.SourceID, cursor, syncOutcome(res.Created, res.Unchanged, res.Failed), time.Now()); err != nil {
		return res, err
	}
	return res, nil
}

// syncOutcome classifies a run: all ids ingested is "ok", nothing ingested is
// "failed", and anything in between is "partial".
func syncOutcome(created, unchanged, failed int) string {
	switch {
	case failed == 0:
		return "ok"
	case created == 0 && unchanged == 0:
		return "failed"
	default:
		return "partial"
	}
}
