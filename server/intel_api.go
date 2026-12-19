package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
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
	s.handle(mux, "GET /api/intel/records/{id}", perm.Authenticated, s.lookupIntelRecord)
	s.handle(mux, "POST /api/intel/sources/{id}/sync", perm.Authenticated, s.syncIntelSource)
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
}

const intelSyncTimeout = 2 * time.Minute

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
	if _, err := s.m.pg.Intelligence().GetSource(id); err != nil {
		if errors.Is(err, db.ErrIntelSourceNotFound) {
			writeErr(w, 404, "source not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}

	ids := intel.DefaultOSVWatchlist
	if r.ContentLength != 0 {
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
			writeErr(w, 400, "invalid body")
			return
		}
		if len(body.IDs) > 0 {
			ids = body.IDs
		}
	}

	ig := &intel.Ingester{Client: intel.NewOSVClient(), Store: s.m.pg.Intelligence(), SourceID: id}
	ctx, cancel := context.WithTimeout(r.Context(), intelSyncTimeout)
	defer cancel()
	res, err := ig.Sync(ctx, ids)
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
