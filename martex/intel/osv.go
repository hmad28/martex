// Package intel ingests official security-intelligence feeds into the MARTEX
// catalog (db.IntelStore). It reads only allowlisted feed APIs over a fixed
// host and writes the local catalog. It has no target, no credential, and no
// path to the ARTEX execution engine: fetched content is stored as data and
// never executed, and this package never touches assets, tasks or findings.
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
	"regexp"
	"time"
)

const (
	osvBaseURL      = "https://api.osv.dev"
	osvUserAgent    = "martex-intel" // generic: no cookies, no host or user data
	maxOSVBodyBytes = 5 << 20        // 5 MiB per advisory; feed content is untrusted
	osvHTTPTimeout  = 30 * time.Second
)

// osvIDPattern bounds an advisory id so it cannot inject into the request path.
// OSV ids look like GHSA-…, CVE-…, PYSEC-…, OSV-….
var osvIDPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{1,63}$`)

// OSVClient fetches single advisories from the OSV.dev REST API. BaseURL is a
// fixed, known feed host (overridden only in tests), so there is no
// user-controlled destination and no SSRF surface.
type OSVClient struct {
	BaseURL string
	HTTP    *http.Client
}

// NewOSVClient returns a client bound to the public OSV.dev API.
func NewOSVClient() *OSVClient {
	return &OSVClient{BaseURL: osvBaseURL, HTTP: &http.Client{Timeout: osvHTTPTimeout}}
}

// OSVRecord is the subset of the OSV schema the catalog needs, plus the full
// advisory re-serialized in canonical (sorted-key) form. Canonical is what is
// stored as revision metadata and hashed, so byte-level reorderings of
// identical content deduplicate to a single revision.
type OSVRecord struct {
	ID        string
	Aliases   []string
	Published string
	Modified  string
	Withdrawn string
	Canonical []byte
}

// ContentHash is the stable sha-256 of the canonical document.
func (r OSVRecord) ContentHash() string {
	sum := sha256.Sum256(r.Canonical)
	return hex.EncodeToString(sum[:])
}

// State maps the OSV withdrawn marker to a catalog revision state.
func (r OSVRecord) State() string {
	if r.Withdrawn != "" {
		return "withdrawn"
	}
	return "active"
}

// VulnURL is the canonical source URL for an advisory id.
func (c *OSVClient) VulnURL(id string) string {
	return c.BaseURL + "/v1/vulns/" + url.PathEscape(id)
}

// FetchVuln GETs one advisory by id. It enforces a request timeout, a response
// size cap and a 200 status, and returns the canonicalized record.
func (c *OSVClient) FetchVuln(ctx context.Context, id string) (*OSVRecord, error) {
	if !osvIDPattern.MatchString(id) {
		return nil, fmt.Errorf("intel: invalid OSV id %q", id)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.VulnURL(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", osvUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("intel: OSV %s returned HTTP %d", id, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOSVBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxOSVBodyBytes {
		return nil, fmt.Errorf("intel: OSV %s response exceeds %d bytes", id, maxOSVBodyBytes)
	}
	return parseOSV(body)
}

// parseOSV canonicalizes an OSV advisory and extracts the catalog fields.
// Re-marshalling the decoded document makes object-key order deterministic
// (encoding/json sorts map keys), so the content hash is stable across
// reorderings of identical content.
//
// shortcut: canonicalization is key-order only; JSON numbers round-trip through
// float64, so two semantically equal numbers (7 and 7.0) hash alike. Fine for
// OSV, which is string-dominated. Revisit if a feed carries large integer ids
// as JSON numbers.
func parseOSV(body []byte) (*OSVRecord, error) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("intel: decode OSV: %w", err)
	}
	id, _ := doc["id"].(string)
	if id == "" {
		return nil, fmt.Errorf("intel: OSV document has no id")
	}
	canonical, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return &OSVRecord{
		ID:        id,
		Aliases:   stringSlice(doc["aliases"]),
		Published: stringField(doc, "published"),
		Modified:  stringField(doc, "modified"),
		Withdrawn: stringField(doc, "withdrawn"),
		Canonical: canonical,
	}, nil
}

func stringField(doc map[string]any, key string) string {
	s, _ := doc[key].(string)
	return s
}

func stringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// parseOSVTime parses an OSV RFC3339 timestamp, returning nil when empty or
// malformed: a bad timestamp must not fail the whole ingest.
func parseOSVTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &t
}
