package server

import (
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// MARTEX Intel read API: list configured feeds with their sync health, and
// resolve any identifier (a record's stable id or a cross-ecosystem alias it
// carries) to the catalog records that carry it. Read-only — the catalog is
// written by the feed ingesters (martex/intel), never by these handlers.
func (s *Server) registerIntel(mux *apiMux) {
	s.handle(mux, "GET /api/intel/sources", perm.Authenticated, s.listIntelSources)
	s.handle(mux, "GET /api/intel/records/{id}", perm.Authenticated, s.lookupIntelRecord)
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
