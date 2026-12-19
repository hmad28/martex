package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// CISA KEV (Known Exploited Vulnerabilities): a single bulk JSON catalog of CVEs
// with confirmed in-the-wild exploitation. Unlike OSV (fetched one id at a
// time), the whole catalog is fetched in one request and each entry becomes a
// record of category 'exploited'. The feed is untrusted data: stored, hashed
// and never executed.
const (
	kevCatalogURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevUserAgent    = "martex-intel" // generic: no cookies, no host or user data
	maxKEVBodyBytes = 32 << 20       // 32 MiB; the full catalog is a few MiB and grows
	kevHTTPTimeout  = 60 * time.Second
)

// KEVClient fetches the CISA KEV catalog from a fixed, known host (overridden
// only in tests), so there is no user-controlled destination and no SSRF
// surface.
type KEVClient struct {
	URL  string
	HTTP *http.Client
}

// NewKEVClient returns a client bound to the public CISA KEV feed.
func NewKEVClient() *KEVClient {
	return &KEVClient{URL: kevCatalogURL, HTTP: &http.Client{Timeout: kevHTTPTimeout}}
}

// KEVRecord is one exploited-vulnerability entry: its CVE id plus the entry
// re-serialized in canonical (sorted-key) form, hashed for revision dedup.
type KEVRecord struct {
	CVEID     string
	Canonical []byte
}

// ContentHash is the stable sha-256 of the canonical entry.
func (r KEVRecord) ContentHash() string {
	sum := sha256.Sum256(r.Canonical)
	return hex.EncodeToString(sum[:])
}

// KEVCatalog is the parsed feed: its release version (used as the sync cursor)
// and the per-entry records.
type KEVCatalog struct {
	Version string
	Records []KEVRecord
}

// FetchCatalog GETs the full KEV catalog, enforcing a timeout, a size cap and a
// 200 status.
func (c *KEVClient) FetchCatalog(ctx context.Context) (*KEVCatalog, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", kevUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("intel: KEV feed returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKEVBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxKEVBodyBytes {
		return nil, fmt.Errorf("intel: KEV feed exceeds %d bytes", maxKEVBodyBytes)
	}
	return parseKEV(body)
}

// parseKEV extracts the catalog version and one canonicalized record per
// vulnerability. A malformed entry (no cveID) is skipped, not fatal, so one bad
// row does not drop the whole catalog; an empty catalog is an error.
func parseKEV(body []byte) (*KEVCatalog, error) {
	var doc struct {
		CatalogVersion  string           `json:"catalogVersion"`
		DateReleased    string           `json:"dateReleased"`
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("intel: decode KEV: %w", err)
	}
	cat := &KEVCatalog{Version: doc.CatalogVersion}
	if cat.Version == "" {
		cat.Version = doc.DateReleased
	}
	for _, v := range doc.Vulnerabilities {
		id, _ := v["cveID"].(string)
		if id == "" {
			continue
		}
		canonical, err := json.Marshal(v) // encoding/json sorts map keys → stable hash
		if err != nil {
			continue
		}
		cat.Records = append(cat.Records, KEVRecord{CVEID: id, Canonical: canonical})
	}
	if len(cat.Records) == 0 {
		return nil, fmt.Errorf("intel: KEV catalog has no vulnerabilities")
	}
	return cat, nil
}

// KEVIngester fetches the KEV catalog and writes each entry to the catalog under
// one configured source. It performs no target interaction.
type KEVIngester struct {
	Client   *KEVClient
	Store    *db.IntelStore
	SourceID int64
}

// Sync fetches the whole catalog and ingests every entry, then records the run
// outcome. A whole-feed fetch failure keeps the source's previous cursor. Like
// the OSV sync, the cursor (the catalog version) advances only on a clean run.
//
// shortcut: synchronous and one transaction per entry (~1k+ rows on first sync),
// bounded by the caller's request timeout. Move to a background job if the
// catalog grows past what a request can finish.
func (ig *KEVIngester) Sync(ctx context.Context) (SyncResult, error) {
	var res SyncResult
	cat, err := ig.Client.FetchCatalog(ctx)
	if err != nil {
		// Whole-feed failure: record it, keep the previous cursor.
		if src, e := ig.Store.GetSource(ig.SourceID); e == nil {
			_ = ig.Store.SetSourceSync(ig.SourceID, src.SyncCursor, "failed", time.Now())
		}
		return res, err
	}
	for _, rec := range cat.Records {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		res.Fetched++
		_, _, created, err := ig.Store.IngestRecordRevision(
			ig.SourceID, rec.CVEID, "exploited", nil,
			rec.ContentHash(), "active", nil, nil, ig.Client.URL, rec.Canonical)
		switch {
		case err != nil:
			res.Failed++
			res.Errors = append(res.Errors, rec.CVEID+": "+err.Error())
		case created:
			res.Created++
		default:
			res.Unchanged++
		}
	}
	res.Cursor = cat.Version

	cursor := res.Cursor
	if !res.advancesCursor() {
		if src, e := ig.Store.GetSource(ig.SourceID); e == nil {
			cursor = src.SyncCursor
		}
	}
	if err := ig.Store.SetSourceSync(ig.SourceID, cursor, syncOutcome(res.Created, res.Unchanged, res.Failed), time.Now()); err != nil {
		return res, err
	}
	return res, nil
}
