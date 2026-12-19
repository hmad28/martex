package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/martex/intel"
	"github.com/Autumn-27/artex/server/perm"
)

// MARTEX Intel API: list configured feeds with their sync health, resolve any
// identifier (a record's stable id or a cross-ecosystem alias it carries) to
// the catalog records that carry it, and trigger a feed sync. The catalog is
// written only by the feed ingesters (martex/intel) — the read handlers never
// write, and the sync handler writes solely through the ingester.
func (s *Server) registerIntel(mux *apiMux) {
	s.handle(mux, "GET /api/intel/sources", perm.Authenticated, s.listIntelSources)
	s.handle(mux, "GET /api/intel/records", perm.Authenticated, s.browseIntelRecords)
	s.handle(mux, "GET /api/intel/records/{id}", perm.Authenticated, s.lookupIntelRecord)
	s.handle(mux, "POST /api/intel/sources/{id}/sync", perm.Authenticated, s.syncIntelSource)
	s.handle(mux, "POST /api/intel/records/{id}/review", perm.Authenticated, s.reviewIntelRecord)
	s.handle(mux, "POST /api/intel/writeups", perm.Authenticated, s.createIntelWriteup)
}

// seedIntelSources registers the built-in OSV feed once, idempotently, so a
// fresh install shows the feed in the source-health view. It performs no
// network: the catalog stays empty until an operator triggers a sync.
func (s *Server) seedIntelSources() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if _, _, err := s.m.pg.Intelligence().UpsertSource(
		intel.OSVSourceKind, intel.OSVSourceName, intel.OSVSourceURL, "authoritative"); err != nil {
		log.Printf("[intel] seed OSV source: %v", err)
	}
	if _, _, err := s.m.pg.Intelligence().UpsertSource(
		intel.KEVSourceKind, intel.KEVSourceName, intel.KEVSourceURL, "authoritative"); err != nil {
		log.Printf("[intel] seed KEV source: %v", err)
	}
	if _, _, err := s.m.pg.Intelligence().UpsertSource(
		intel.NVDSourceKind, intel.NVDSourceName, intel.NVDSourceURL, "authoritative"); err != nil {
		log.Printf("[intel] seed NVD source: %v", err)
	}
	if _, _, err := s.m.pg.Intelligence().UpsertSource(
		intel.ResearchSourceKind, intel.ResearchSourceName, "", intel.ResearchSourceTrust); err != nil {
		log.Printf("[intel] seed research source: %v", err)
	}
}

const intelSyncTimeout = 2 * time.Minute

// decodeWatchlist reads an optional {"ids":[...]} override from a per-id feed's
// sync body, returning def when the body is empty. A malformed body is an error.
func decodeWatchlist(r *http.Request, def []string) ([]string, error) {
	if r.ContentLength == 0 {
		return def, nil
	}
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		return nil, err
	}
	if len(body.IDs) > 0 {
		return body.IDs, nil
	}
	return def, nil
}

// syncIntelSource fetches a feed's advisories into the catalog. With no body it
// uses the built-in starter watch-list; a JSON body {"ids":[...]} overrides it.
// It runs synchronously and returns the sync result.
//
// shortcut: synchronous and bounded to intelSyncTimeout, sized for a short
// watch-list of a handful of advisories. Move to a background job if watch-lists
// grow large enough to outlast a request.
func (s *Server) syncIntelSource(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid source id")
		return
	}
	src, err := s.m.pg.Intelligence().GetSource(id)
	if err != nil {
		if errors.Is(err, db.ErrIntelSourceNotFound) {
			writeErr(w, 404, "source not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), intelSyncTimeout)
	defer cancel()
	store := s.m.pg.Intelligence()

	var res intel.SyncResult
	switch src.Kind {
	case intel.OSVSourceKind:
		ids, derr := decodeWatchlist(r, intel.DefaultOSVWatchlist)
		if derr != nil {
			writeErr(w, 400, "invalid body")
			return
		}
		res, err = (&intel.Ingester{Client: intel.NewOSVClient(), Store: store, SourceID: id}).Sync(ctx, ids)
	case intel.NVDSourceKind:
		ids, derr := decodeWatchlist(r, intel.DefaultNVDWatchlist)
		if derr != nil {
			writeErr(w, 400, "invalid body")
			return
		}
		res, err = (&intel.NVDIngester{Client: intel.NewNVDClient(), Store: store, SourceID: id}).Sync(ctx, ids)
	case intel.KEVSourceKind:
		res, err = (&intel.KEVIngester{Client: intel.NewKEVClient(), Store: store, SourceID: id}).Sync(ctx)
	default:
		// Other kinds (e.g. research write-ups) are populated through their own
		// handlers, not this sync.
		writeErr(w, 400, "source does not support automatic sync")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// listIntelSources returns every configured feed with its sync cursor, last
// status and last sync time — the source-health view.
func (s *Server) listIntelSources(w http.ResponseWriter, r *http.Request) {
	srcs, err := s.m.pg.Intelligence().ListSources()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if srcs == nil {
		srcs = []db.IntelSource{}
	}
	writeJSON(w, 200, map[string]any{"sources": srcs})
}

// lookupIntelRecord resolves {id} (stable id or alias) to the records carrying
// it. Several records can share one alias, so records is always a list; an
// unknown identifier returns an empty list, not 404.
func (s *Server) lookupIntelRecord(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	recs, err := s.m.pg.Intelligence().FindByAlias(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if recs == nil {
		recs = []db.IntelRecord{}
	}
	writeJSON(w, 200, map[string]any{"identifier": id, "records": recs})
}

// reviewIntelRecord promotes a record out of pending review (stamps reviewed_at)
// by numeric id. 404 when no such record exists.
func (s *Server) reviewIntelRecord(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid record id")
		return
	}
	if err := s.m.pg.Intelligence().SetReviewed(id); err != nil {
		if errors.Is(err, db.ErrIntelRecordNotFound) {
			writeErr(w, 404, "record not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "reviewed": true})
}

// browseIntelRecords lists catalog records newest-first for the browse/search
// view. Query params: category (exact), q (substring of stable id or alias),
// review=pending (only unreviewed records), limit (1-200, default 50),
// offset (>=0). The store clamps limit/offset.
func (s *Server) browseIntelRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	pendingOnly := q.Get("review") == "pending"
	recs, err := s.m.pg.Intelligence().ListRecords(q.Get("category"), q.Get("q"), pendingOnly, limit, offset)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if recs == nil {
		recs = []db.IntelRecordSummary{}
	}
	writeJSON(w, 200, map[string]any{"records": recs, "offset": offset, "count": len(recs)})
}

const (
	// maxWriteupBytes caps the pasted write-up body: a long article, not a book.
	maxWriteupBytes = 1 << 20 // 1 MiB
	// writeupExtractMaxTokens bounds the extraction reply (a small JSON object).
	writeupExtractMaxTokens = 2048
	writeupExtractTimeout   = 2 * time.Minute
)

// createIntelWriteup extracts structured intel from a pasted security write-up
// and files it in the catalog under the quarantined research source for human
// review. The body is {text, source_url?}: text is the write-up itself (paste
// works for login-gated sources); source_url is provenance only and is NOT
// fetched — a user-supplied URL fetched server-side would be an SSRF sink.
//
// shortcut: paste only. Server-side fetch of a public write-up URL needs an
// SSRF guard (scheme + private-range blocking) and is a separate slice.
func (s *Server) createIntelWriteup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text      string `json:"text"`
		SourceURL string `json:"source_url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxWriteupBytes)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if strings.TrimSpace(body.Text) == "" {
		writeErr(w, 400, "text is required")
		return
	}

	prov, _, err := s.judgeProvider(0)
	if err != nil {
		writeErr(w, 503, "no LLM configured for extraction: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), writeupExtractTimeout)
	defer cancel()
	out, err := streamCollectText(ctx, prov, intel.WriteupExtractPrompt, body.Text, writeupExtractMaxTokens)
	if err != nil {
		writeErr(w, 502, "extraction failed: "+err.Error())
		return
	}
	rec, err := intel.ParseWriteup([]byte(out))
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}

	// Ensure the quarantined research source exists and get its id (idempotent).
	srcID, _, err := s.m.pg.Intelligence().UpsertSource(
		intel.ResearchSourceKind, intel.ResearchSourceName, "", intel.ResearchSourceTrust)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	recordID, revision, created, err := s.m.pg.Intelligence().IngestRecordRevision(
		srcID, rec.Key(body.SourceURL), "writeup", rec.Aliases,
		rec.ContentHash(), "active", nil, nil, body.SourceURL, json.RawMessage(rec.Canonical))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"record_id":  recordID,
		"revision":   revision,
		"created":    created,
		"title":      rec.Title,
		"vuln_class": rec.VulnClass,
		"aliases":    rec.Aliases,
	})
}
