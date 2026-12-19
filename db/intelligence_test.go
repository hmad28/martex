package db

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Deleting the source cascades to its records and revisions (ON DELETE CASCADE).
func cleanupIntelSource(d *DB, id int64) {
	d.Exec(`DELETE FROM intelligence_sources WHERE id = $1`, id)
}

func TestIntelSourceUpsertAndSync(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	id, created, err := is.UpsertSource("osv", "OSV.dev", "https://api.osv.dev", "authoritative")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, id)
	if !created {
		t.Error("first upsert should report created=true")
	}

	// Same kind+name dedupes to the same row.
	id2, created2, err := is.UpsertSource("osv", "osv.dev", "", "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id {
		t.Fatalf("dedup failed: %d != %d", id2, id)
	}
	if created2 {
		t.Error("repeat upsert should report created=false")
	}

	now := time.Now()
	if err := is.SetSourceSync(id, "cursor-123", "ok", now); err != nil {
		t.Fatal(err)
	}
	srcs, err := is.ListSources()
	if err != nil {
		t.Fatal(err)
	}
	var got *IntelSource
	for i := range srcs {
		if srcs[i].ID == id {
			got = &srcs[i]
		}
	}
	if got == nil {
		t.Fatal("source not listed")
	}
	if got.SyncCursor != "cursor-123" || got.LastStatus != "ok" || got.LastSyncAt == nil {
		t.Errorf("sync state not recorded: %+v", got)
	}
	if err := is.SetSourceSync(999999, "x", "ok", now); !errors.Is(err, ErrIntelSourceNotFound) {
		t.Errorf("SetSourceSync on missing source = %v, want ErrIntelSourceNotFound", err)
	}
}

func TestIntelRecordUpsertDedupAndAliasUnion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	srcID, _, err := is.UpsertSource("ghsa", "GitHub Advisories (rec)", "", "authoritative")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, srcID)

	id, created, err := is.UpsertRecord(srcID, "CVE-2024-0001", "advisory", []string{"GHSA-aaaa"})
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Error("first record upsert should be created=true")
	}

	// Case-insensitive stable id dedupes; new alias is unioned in.
	id2, created2, err := is.UpsertRecord(srcID, "cve-2024-0001", "advisory", []string{"OSV-2024-1"})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id || created2 {
		t.Fatalf("record dedup failed: id=%d created=%v", id2, created2)
	}
	rec, err := is.GetRecord("CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Aliases) != 2 || !hasAlias(rec.Aliases, "GHSA-aaaa") || !hasAlias(rec.Aliases, "OSV-2024-1") {
		t.Errorf("alias union failed: %v", rec.Aliases)
	}
}

func TestIntelAddRevisionIncrementAndContentDedup(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	srcID, _, err := is.UpsertSource("osv", "OSV (rev)", "", "authoritative")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, srcID)
	recID, _, err := is.UpsertRecord(srcID, "OSV-2024-0002", "advisory", nil)
	if err != nil {
		t.Fatal(err)
	}

	meta := json.RawMessage(`{"title":"v1"}`)
	pub := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	revID, rev, created, err := is.AddRevision(recID, srcID, "hash-a", "active", &pub, nil, "https://osv.dev/OSV-2024-0002", meta)
	if err != nil {
		t.Fatal(err)
	}
	if !created || rev != 1 {
		t.Fatalf("first revision: created=%v rev=%d, want true/1", created, rev)
	}

	// Same content hash is a no-op: no new revision, same number returned.
	revID2, rev2, created2, err := is.AddRevision(recID, srcID, "hash-a", "active", &pub, nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if created2 || rev2 != 1 || revID2 != revID {
		t.Fatalf("unchanged re-fetch wrote a revision: created=%v rev=%d id=%d", created2, rev2, revID2)
	}

	// Changed content advances the counter and mirrors state onto the record.
	_, rev3, created3, err := is.AddRevision(recID, srcID, "hash-b", "withdrawn", &pub, nil, "", json.RawMessage(`{"title":"v2"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !created3 || rev3 != 2 {
		t.Fatalf("changed revision: created=%v rev=%d, want true/2", created3, rev3)
	}

	rec, err := is.GetRecord("OSV-2024-0002")
	if err != nil {
		t.Fatal(err)
	}
	if rec.LatestRevision != 2 || rec.Status != "withdrawn" {
		t.Errorf("record not updated: latest=%d status=%s", rec.LatestRevision, rec.Status)
	}
	latest, err := is.GetLatestRevision(recID)
	if err != nil {
		t.Fatal(err)
	}
	if latest.Revision != 2 || latest.ContentHash != "hash-b" {
		t.Errorf("latest revision = rev %d hash %s, want 2/hash-b", latest.Revision, latest.ContentHash)
	}
}

func TestIntelWithdrawAndSupersede(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	srcID, _, err := is.UpsertSource("cve", "CVE List (status)", "", "authoritative")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, srcID)
	if _, _, err := is.UpsertRecord(srcID, "CVE-2024-0003", "advisory", nil); err != nil {
		t.Fatal(err)
	}

	if err := is.MarkSuperseded("CVE-2024-0003", "CVE-2024-9999"); err != nil {
		t.Fatal(err)
	}
	rec, err := is.GetRecord("CVE-2024-0003")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "superseded" || rec.SupersededBy == nil || *rec.SupersededBy != "CVE-2024-9999" {
		t.Errorf("supersede not recorded: status=%s by=%v", rec.Status, rec.SupersededBy)
	}
	if err := is.MarkWithdrawn("CVE-2024-0003"); err != nil {
		t.Fatal(err)
	}
	if err := is.MarkWithdrawn("CVE-0000-0000"); !errors.Is(err, ErrIntelRecordNotFound) {
		t.Errorf("MarkWithdrawn on missing record = %v, want ErrIntelRecordNotFound", err)
	}
}

func TestIntelFindByAlias(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	srcID, _, err := is.UpsertSource("osv", "OSV (alias)", "", "authoritative")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, srcID)

	// recA is the CVE itself, listing a GHSA alias; recB is a GHSA that lists the
	// same CVE. One identifier must resolve to both, without merging them.
	if _, _, err := is.UpsertRecord(srcID, "CVE-2024-7777", "advisory", []string{"GHSA-aaaa-bbbb-cccc"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.UpsertRecord(srcID, "GHSA-dddd-eeee-ffff", "advisory", []string{"CVE-2024-7777"}); err != nil {
		t.Fatal(err)
	}

	// The CVE resolves to recA (own id) and recB (alias), case-insensitively.
	got, err := is.FindByAlias("cve-2024-7777")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("FindByAlias(CVE) = %d records, want 2", len(got))
	}

	// A GHSA alias (upper-cased in the query) resolves to the record listing it.
	got, err = is.FindByAlias("GHSA-AAAA-BBBB-CCCC")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].StableID != "CVE-2024-7777" {
		t.Fatalf("FindByAlias(GHSA alias) = %+v, want the CVE record", got)
	}

	// Unknown identifier resolves to nothing.
	got, err = is.FindByAlias("CVE-0000-0000")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("FindByAlias(unknown) = %d, want 0", len(got))
	}
}

func TestIntelIngestRecordRevisionAtomic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	srcID, _, err := is.UpsertSource("osv", "OSV (ingest)", "", "authoritative")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, srcID)

	pub := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	recID, rev, created, err := is.IngestRecordRevision(srcID, "OSV-2024-5555", "advisory",
		[]string{"CVE-2024-5555"}, "hash-1", "active", &pub, &pub, "https://osv.dev/OSV-2024-5555",
		json.RawMessage(`{"title":"v1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !created || rev != 1 {
		t.Fatalf("first ingest: created=%v rev=%d, want true/1", created, rev)
	}
	// Record and its first revision both landed in one transaction.
	rec, err := is.GetRecord("OSV-2024-5555")
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID != recID || rec.LatestRevision != 1 || rec.Status != "active" || !hasAlias(rec.Aliases, "CVE-2024-5555") {
		t.Errorf("record not fully landed: %+v", rec)
	}
	latest, err := is.GetLatestRevision(recID)
	if err != nil {
		t.Fatal(err)
	}
	if latest.ContentHash != "hash-1" {
		t.Errorf("first revision missing: %+v", latest)
	}

	// Same content writes no revision, but a new alias still unions in.
	_, rev2, created2, err := is.IngestRecordRevision(srcID, "OSV-2024-5555", "advisory",
		[]string{"GHSA-xxxx"}, "hash-1", "active", &pub, &pub, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if created2 || rev2 != 1 {
		t.Fatalf("unchanged content wrote a revision: created=%v rev=%d", created2, rev2)
	}
	if rec, _ = is.GetRecord("OSV-2024-5555"); !hasAlias(rec.Aliases, "GHSA-xxxx") {
		t.Errorf("alias not unioned on unchanged content: %v", rec.Aliases)
	}

	// Withdrawn content advances the revision and flips the record status.
	_, rev3, created3, err := is.IngestRecordRevision(srcID, "OSV-2024-5555", "advisory", nil,
		"hash-2", "withdrawn", &pub, &pub, "", json.RawMessage(`{"title":"v2"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !created3 || rev3 != 2 {
		t.Fatalf("withdrawn ingest: created=%v rev=%d, want true/2", created3, rev3)
	}
	if rec, _ = is.GetRecord("OSV-2024-5555"); rec.Status != "withdrawn" || rec.LatestRevision != 2 {
		t.Errorf("withdrawal not applied: status=%s latest=%d", rec.Status, rec.LatestRevision)
	}
}

func TestIntelSetReviewed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	srcID, _, err := is.UpsertSource("research", "WU (review)", "", "quarantine")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, srcID)

	recID, _, _, err := is.IngestRecordRevision(srcID, "writeup:rev1", "writeup", nil,
		"h1", "active", nil, nil, "", json.RawMessage(`{"title":"t"}`))
	if err != nil {
		t.Fatal(err)
	}

	// Pending until reviewed.
	rec, err := is.GetRecord("writeup:rev1")
	if err != nil {
		t.Fatal(err)
	}
	if rec.ReviewedAt != nil {
		t.Errorf("new record already reviewed: %v", rec.ReviewedAt)
	}

	if err := is.SetReviewed(recID); err != nil {
		t.Fatal(err)
	}
	if rec, err = is.GetRecord("writeup:rev1"); err != nil || rec.ReviewedAt == nil {
		t.Errorf("record not marked reviewed: rec=%+v err=%v", rec, err)
	}

	// Unknown id reports not found.
	if err := is.SetReviewed(rec.ID + 999999); !errors.Is(err, ErrIntelRecordNotFound) {
		t.Errorf("SetReviewed(unknown) = %v, want ErrIntelRecordNotFound", err)
	}
}

func hasAlias(aliases []string, want string) bool {
	for _, a := range aliases {
		if a == want {
			return true
		}
	}
	return false
}

func TestIntelListRecords(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	is := d.Intelligence()

	srcID, _, err := is.UpsertSource("osv", "OSV (list)", "", "authoritative")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupIntelSource(d, srcID)

	// Two advisories (one carrying a CVE alias) and one write-up.
	if _, _, _, err := is.IngestRecordRevision(srcID, "OSV-LIST-1", "advisory",
		[]string{"CVE-2024-9001"}, "h1", "active", nil, nil, "", json.RawMessage(`{"title":"adv one"}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := is.IngestRecordRevision(srcID, "OSV-LIST-2", "advisory",
		nil, "h2", "active", nil, nil, "", json.RawMessage(`{"title":"adv two"}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := is.IngestRecordRevision(srcID, "writeup:abc123", "writeup",
		nil, "h3", "active", nil, nil, "https://ex.com/wu", json.RawMessage(`{"title":"idor wu","vuln_class":"idor"}`)); err != nil {
		t.Fatal(err)
	}

	// No filter: all three, each with its source kind and latest metadata.
	all, err := is.ListRecords("", "", false, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("ListRecords(all) = %d, want 3", len(all))
	}
	if all[0].SourceKind != "osv" || len(all[0].Metadata) == 0 {
		t.Errorf("summary missing join fields: %+v", all[0])
	}

	// Category filter isolates the write-up.
	wu, err := is.ListRecords("writeup", "", false, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(wu) != 1 || wu[0].StableID != "writeup:abc123" {
		t.Fatalf("ListRecords(writeup) = %+v, want the write-up", wu)
	}

	// pendingOnly returns records with no reviewed_at; after reviewing the
	// write-up it drops out of the pending list.
	pending, err := is.ListRecords("", "", true, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 3 {
		t.Fatalf("ListRecords(pending) = %d, want 3 (none reviewed yet)", len(pending))
	}
	if err := is.SetReviewed(wu[0].ID); err != nil {
		t.Fatal(err)
	}
	pending, err = is.ListRecords("", "", true, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 {
		t.Fatalf("ListRecords(pending) after review = %d, want 2", len(pending))
	}

	// Query matches a substring of a stable id and of an alias, case-insensitively.
	byKey, err := is.ListRecords("", "list-2", false, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(byKey) != 1 || byKey[0].StableID != "OSV-LIST-2" {
		t.Fatalf("ListRecords(q=list-2) = %+v", byKey)
	}
	byAlias, err := is.ListRecords("", "cve-2024-9001", false, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(byAlias) != 1 || byAlias[0].StableID != "OSV-LIST-1" {
		t.Fatalf("ListRecords(q=alias) = %+v", byAlias)
	}

	// Pagination: limit 2 then offset 2 covers all three without overlap.
	page1, err := is.ListRecords("", "", false, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	page2, err := is.ListRecords("", "", false, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || len(page2) != 1 {
		t.Fatalf("pagination sizes = %d/%d, want 2/1", len(page1), len(page2))
	}
	if page1[0].ID == page2[0].ID {
		t.Error("pagination overlap between pages")
	}
}
