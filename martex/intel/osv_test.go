package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseOSVCanonicalDeterministic(t *testing.T) {
	// Same content, different key order, must canonicalize to the same hash.
	a := []byte(`{"id":"OSV-2024-1","aliases":["CVE-2024-1","GHSA-aa"],"modified":"2024-01-01T00:00:00Z","summary":"s"}`)
	b := []byte(`{"summary":"s","modified":"2024-01-01T00:00:00Z","aliases":["CVE-2024-1","GHSA-aa"],"id":"OSV-2024-1"}`)
	ra, err := parseOSV(a)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := parseOSV(b)
	if err != nil {
		t.Fatal(err)
	}
	if ra.ContentHash() != rb.ContentHash() {
		t.Errorf("reordered-but-equal content hashed differently:\n a=%s\n b=%s", ra.ContentHash(), rb.ContentHash())
	}
	if ra.ID != "OSV-2024-1" || len(ra.Aliases) != 2 {
		t.Errorf("parse mismatch: id=%q aliases=%v", ra.ID, ra.Aliases)
	}
	if ra.State() != "active" {
		t.Errorf("state = %q, want active", ra.State())
	}

	// A different alias set must change the hash.
	rc, _ := parseOSV([]byte(`{"id":"OSV-2024-1","aliases":["CVE-2024-1"],"modified":"2024-01-01T00:00:00Z","summary":"s"}`))
	if rc.ContentHash() == ra.ContentHash() {
		t.Error("changed content produced the same hash")
	}

	// Withdrawn marker maps to the withdrawn state.
	rw, _ := parseOSV([]byte(`{"id":"OSV-2024-2","withdrawn":"2024-03-01T00:00:00Z","modified":"2024-03-01T00:00:00Z"}`))
	if rw.State() != "withdrawn" {
		t.Errorf("withdrawn state = %q, want withdrawn", rw.State())
	}
}

func TestParseOSVNoID(t *testing.T) {
	if _, err := parseOSV([]byte(`{"summary":"no id here"}`)); err == nil {
		t.Error("expected error for document without id")
	}
	if _, err := parseOSV([]byte(`not json`)); err == nil {
		t.Error("expected error for malformed json")
	}
}

func TestFetchVuln(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/v1/vulns/GHSA-good" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"GHSA-good","aliases":["CVE-2024-9"],"published":"2024-01-02T03:04:05Z","modified":"2024-02-02T03:04:05Z"}`))
	}))
	defer srv.Close()
	c := &OSVClient{BaseURL: srv.URL, HTTP: srv.Client()}
	ctx := context.Background()

	rec, err := c.FetchVuln(ctx, "GHSA-good")
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID != "GHSA-good" || len(rec.Aliases) != 1 || rec.Modified != "2024-02-02T03:04:05Z" {
		t.Errorf("unexpected record: %+v", rec)
	}
	if parseOSVTime(rec.Published) == nil {
		t.Error("published should parse")
	}

	if _, err := c.FetchVuln(ctx, "GHSA-missing"); err == nil {
		t.Error("expected error on 404")
	}

	// An invalid id must be rejected before any request is made.
	before := hits
	if _, err := c.FetchVuln(ctx, "../secret"); err == nil {
		t.Error("expected error on invalid id")
	}
	if hits != before {
		t.Error("invalid id should not reach the server")
	}
}

func TestParseOSVTime(t *testing.T) {
	if parseOSVTime("") != nil {
		t.Error("empty should be nil")
	}
	if parseOSVTime("not-a-time") != nil {
		t.Error("garbage should be nil")
	}
	if parseOSVTime("2024-01-02T03:04:05Z") == nil {
		t.Error("valid RFC3339 should parse")
	}
}

func TestAdvancesCursor(t *testing.T) {
	cases := []struct {
		created, unchanged, failed int
		cursor                     string
		want                       bool
	}{
		{3, 0, 0, "2024-01-01T00:00:00Z", true}, // clean run with a timestamp
		{3, 0, 0, "", false},                    // clean but nothing to advance to
		{1, 0, 2, "2024-02-01T00:00:00Z", false}, // had failures: hold the cursor
		{0, 0, 1, "", false},
	}
	for _, c := range cases {
		r := SyncResult{Created: c.created, Unchanged: c.unchanged, Failed: c.failed, Cursor: c.cursor}
		if got := r.advancesCursor(); got != c.want {
			t.Errorf("advancesCursor(created=%d unchanged=%d failed=%d cursor=%q)=%v want %v",
				c.created, c.unchanged, c.failed, c.cursor, got, c.want)
		}
	}
}

func TestSyncOutcome(t *testing.T) {
	cases := []struct {
		created, unchanged, failed int
		want                       string
	}{
		{3, 0, 0, "ok"},
		{0, 2, 0, "ok"},
		{0, 0, 2, "failed"},
		{1, 0, 2, "partial"},
		{0, 1, 2, "partial"},
	}
	for _, c := range cases {
		if got := syncOutcome(c.created, c.unchanged, c.failed); got != c.want {
			t.Errorf("syncOutcome(%d,%d,%d)=%q want %q", c.created, c.unchanged, c.failed, got, c.want)
		}
	}
}
