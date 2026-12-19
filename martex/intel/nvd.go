package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// NVD (NIST National Vulnerability Database) 2.0 API: the authoritative CVE
// record (CVSS, descriptions, references). Fetched one CVE at a time like OSV.
// Untrusted feed content: stored, hashed, never executed.
//
// NVD and KEV both key natively by CVE id, and a record's rkey is globally
// unique. KEV already owns the bare "cve-…" rkey, so an NVD record is namespaced
// ("nvd:CVE-…") and carries the bare CVE as an alias. That keeps the two sources
// as distinct records (advisory vs exploited) without category flip-flop, while
// FindByAlias("CVE-…") still resolves to both (and to any OSV record aliasing it).
const (
	nvdBaseURL      = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdUserAgent    = "martex-intel"
	maxNVDBodyBytes = 8 << 20 // 8 MiB; one CVE record is small, headroom for large ones
	nvdHTTPTimeout  = 30 * time.Second
	// nvdNoKeyDelay paces requests without an API key: NVD allows ~5 requests per
	// rolling 30s unauthenticated, ~50 with a key.
	nvdNoKeyDelay = 6 * time.Second
	// nvdAPIKeyEnv names the optional API key env var (raises the rate limit).
	nvdAPIKeyEnv = "MARTEX_NVD_API_KEY"
)

// NVDClient fetches single CVEs from the NVD 2.0 REST API over a fixed host
// (overridden only in tests), so there is no user-controlled destination.
type NVDClient struct {
	BaseURL string
	HTTP    *http.Client
	APIKey  string
}

// NewNVDClient returns a client bound to the public NVD API, reading an optional
// API key from the environment.
func NewNVDClient() *NVDClient {
	return &NVDClient{
		BaseURL: nvdBaseURL,
		HTTP:    &http.Client{Timeout: nvdHTTPTimeout},
		APIKey:  os.Getenv(nvdAPIKeyEnv),
	}
}

// NVDRecord is the CVE fields the catalog needs plus the CVE object re-serialized
// in canonical (sorted-key) form for content-hash dedup.
type NVDRecord struct {
	ID        string
	Published string
	Modified  string
	Status    string // NVD vulnStatus
	Canonical []byte
}

// ContentHash is the stable sha-256 of the canonical CVE object.
func (r NVDRecord) ContentHash() string {
	sum := sha256.Sum256(r.Canonical)
	return hex.EncodeToString(sum[:])
}

// State maps a Rejected CVE to a withdrawn revision state.
func (r NVDRecord) State() string {
	if strings.EqualFold(r.Status, "Rejected") {
		return "withdrawn"
	}
	return "active"
}

// CVEURL is the NVD query URL for one CVE id.
func (c *NVDClient) CVEURL(id string) string {
	return c.BaseURL + "?cveId=" + url.QueryEscape(id)
}

// FetchCVE GETs one CVE by id, enforcing a timeout, a size cap and a 200 status.
func (c *NVDClient) FetchCVE(ctx context.Context, id string) (*NVDRecord, error) {
	if !osvIDPattern.MatchString(id) {
		return nil, fmt.Errorf("intel: invalid CVE id %q", id)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.CVEURL(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", nvdUserAgent)
	req.Header.Set("Accept", "application/json")
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("intel: NVD %s returned HTTP %d", id, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxNVDBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxNVDBodyBytes {
		return nil, fmt.Errorf("intel: NVD %s response exceeds %d bytes", id, maxNVDBodyBytes)
	}
	return parseNVD(body)
}

// parseNVD extracts the first CVE object from an NVD 2.0 response and
// canonicalizes it (encoding/json sorts map keys → stable hash).
func parseNVD(body []byte) (*NVDRecord, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE map[string]any `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("intel: decode NVD: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 || doc.Vulnerabilities[0].CVE == nil {
		return nil, fmt.Errorf("intel: NVD response has no CVE")
	}
	cve := doc.Vulnerabilities[0].CVE
	id, _ := cve["id"].(string)
	if id == "" {
		return nil, fmt.Errorf("intel: NVD CVE has no id")
	}
	canonical, err := json.Marshal(cve)
	if err != nil {
		return nil, err
	}
	return &NVDRecord{
		ID:        id,
		Published: stringField(cve, "published"),
		Modified:  stringField(cve, "lastModified"),
		Status:    stringField(cve, "vulnStatus"),
		Canonical: canonical,
	}, nil
}

// NVDIngester fetches CVEs by id and writes them to the catalog under one
// configured source. It performs no target interaction.
type NVDIngester struct {
	Client   *NVDClient
	Store    *db.IntelStore
	SourceID int64
}

// IngestOne fetches and stores one CVE as a namespaced advisory record carrying
// the bare CVE id as an alias (see the package note on NVD/KEV rkey sharing).
func (ig *NVDIngester) IngestOne(ctx context.Context, id string) (created bool, modified string, err error) {
	rec, err := ig.Client.FetchCVE(ctx, id)
	if err != nil {
		return false, "", err
	}
	_, _, created, err = ig.Store.IngestRecordRevision(
		ig.SourceID, "nvd:"+rec.ID, "advisory", []string{rec.ID},
		rec.ContentHash(), rec.State(),
		parseOSVTime(rec.Published), parseOSVTime(rec.Modified),
		ig.Client.CVEURL(rec.ID), rec.Canonical)
	if err != nil {
		return false, "", err
	}
	return created, rec.Modified, nil
}

// Sync ingests each CVE id in order, pacing unauthenticated requests to stay
// within NVD's rate limit, then records the run outcome. Cursor/outcome handling
// mirrors the OSV sync: advance only on a clean run, keep the prior cursor
// otherwise.
//
// shortcut: NVD lastModified is not RFC3339 (no zone), so it is used as an
// opaque lexicographic high-water mark and not parsed into published/modified
// (those stay null; the timestamp is in the canonical metadata).
func (ig *NVDIngester) Sync(ctx context.Context, ids []string) (SyncResult, error) {
	var res SyncResult
	for i, id := range ids {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if i > 0 && ig.Client.APIKey == "" {
			if err := sleepCtx(ctx, nvdNoKeyDelay); err != nil {
				return res, err
			}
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
		if modified > res.Cursor {
			res.Cursor = modified
		}
	}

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

// sleepCtx waits d, returning early if the context is cancelled.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// DefaultNVDWatchlist is a small starter set of well-known CVEs so a single
// "Sync now" brings real NVD records into an empty catalog.
//
// shortcut: a fixed list, not discovery. NVD 2.0 supports lastModStartDate
// pagination for full/incremental ingestion; add it when the catalog needs
// coverage beyond keeping these fresh.
var DefaultNVDWatchlist = []string{
	"CVE-2021-44228", // Log4Shell
	"CVE-2017-0144",  // EternalBlue
	"CVE-2014-0160",  // Heartbleed
	"CVE-2019-0708",  // BlueKeep
	"CVE-2021-34527", // PrintNightmare
}
