package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

const kevSample = `{
  "catalogVersion": "2024.12.01",
  "dateReleased": "2024-12-01T00:00:00.000Z",
  "vulnerabilities": [
    {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","dateAdded":"2021-12-10","shortDescription":"Log4Shell"},
    {"cveID":"CVE-2017-0144","vendorProject":"Microsoft","product":"SMBv1","dateAdded":"2022-03-25","shortDescription":"EternalBlue"},
    {"vendorProject":"NoId","product":"skip me"}
  ]
}`

func TestParseKEV(t *testing.T) {
	cat, err := parseKEV([]byte(kevSample))
	if err != nil {
		t.Fatalf("parseKEV: %v", err)
	}
	if cat.Version != "2024.12.01" {
		t.Errorf("version = %q", cat.Version)
	}
	if len(cat.Records) != 2 { // the entry without cveID is skipped
		t.Fatalf("records = %d, want 2", len(cat.Records))
	}
	if cat.Records[0].CVEID != "CVE-2021-44228" || cat.Records[0].ContentHash() == "" {
		t.Errorf("first record = %+v", cat.Records[0])
	}
}

func TestParseKEVEmpty(t *testing.T) {
	if _, err := parseKEV([]byte(`{"catalogVersion":"x","vulnerabilities":[]}`)); err == nil {
		t.Error("expected error for empty catalog")
	}
}

func TestParseKEVVersionFallback(t *testing.T) {
	cat, err := parseKEV([]byte(`{"dateReleased":"2024-12-01","vulnerabilities":[{"cveID":"CVE-1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if cat.Version != "2024-12-01" {
		t.Errorf("version fallback = %q, want dateReleased", cat.Version)
	}
}

func TestParseKEVCanonicalDeterministic(t *testing.T) {
	a := []byte(`{"catalogVersion":"v","vulnerabilities":[{"cveID":"CVE-9","product":"p","vendorProject":"q"}]}`)
	b := []byte(`{"catalogVersion":"v","vulnerabilities":[{"vendorProject":"q","cveID":"CVE-9","product":"p"}]}`)
	ca, _ := parseKEV(a)
	cb, _ := parseKEV(b)
	if ca.Records[0].ContentHash() != cb.Records[0].ContentHash() {
		t.Error("key order changed the content hash")
	}
}

func TestFetchCatalog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(kevSample))
	}))
	defer srv.Close()

	c := &KEVClient{URL: srv.URL, HTTP: srv.Client()}
	cat, err := c.FetchCatalog(context.Background())
	if err != nil {
		t.Fatalf("FetchCatalog: %v", err)
	}
	if len(cat.Records) != 2 {
		t.Errorf("records = %d, want 2", len(cat.Records))
	}
}

func TestFetchCatalogNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := &KEVClient{URL: srv.URL, HTTP: srv.Client()}
	if _, err := c.FetchCatalog(context.Background()); err == nil {
		t.Error("expected error on non-200")
	}
}
