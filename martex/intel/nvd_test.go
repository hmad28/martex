package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

const nvdSample = `{
  "resultsPerPage": 1,
  "vulnerabilities": [
    {"cve": {
      "id": "CVE-2021-44228",
      "published": "2021-12-10T10:15:09.143",
      "lastModified": "2023-11-07T03:39:48.627",
      "vulnStatus": "Analyzed",
      "descriptions": [{"lang": "en", "value": "Log4Shell"}]
    }}
  ]
}`

func TestParseNVD(t *testing.T) {
	rec, err := parseNVD([]byte(nvdSample))
	if err != nil {
		t.Fatalf("parseNVD: %v", err)
	}
	if rec.ID != "CVE-2021-44228" {
		t.Errorf("id = %q", rec.ID)
	}
	if rec.Modified != "2023-11-07T03:39:48.627" {
		t.Errorf("modified = %q", rec.Modified)
	}
	if rec.State() != "active" || rec.ContentHash() == "" {
		t.Errorf("state/hash wrong: state=%s hash=%s", rec.State(), rec.ContentHash())
	}
}

func TestParseNVDRejected(t *testing.T) {
	body := `{"vulnerabilities":[{"cve":{"id":"CVE-9999-0001","vulnStatus":"Rejected"}}]}`
	rec, err := parseNVD([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if rec.State() != "withdrawn" {
		t.Errorf("rejected CVE state = %q, want withdrawn", rec.State())
	}
}

func TestParseNVDNoCVE(t *testing.T) {
	if _, err := parseNVD([]byte(`{"vulnerabilities":[]}`)); err == nil {
		t.Error("expected error for empty response")
	}
}

func TestParseNVDCanonicalDeterministic(t *testing.T) {
	a := []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-1","vulnStatus":"Analyzed","published":"p"}}]}`)
	b := []byte(`{"vulnerabilities":[{"cve":{"published":"p","id":"CVE-1","vulnStatus":"Analyzed"}}]}`)
	ra, _ := parseNVD(a)
	rb, _ := parseNVD(b)
	if ra.ContentHash() != rb.ContentHash() {
		t.Error("key order changed the content hash")
	}
}

func TestFetchCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cveId") != "CVE-2021-44228" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(nvdSample))
	}))
	defer srv.Close()

	c := &NVDClient{BaseURL: srv.URL, HTTP: srv.Client()}
	rec, err := c.FetchCVE(context.Background(), "CVE-2021-44228")
	if err != nil {
		t.Fatalf("FetchCVE: %v", err)
	}
	if rec.ID != "CVE-2021-44228" {
		t.Errorf("id = %q", rec.ID)
	}
}

func TestFetchCVEBadID(t *testing.T) {
	c := &NVDClient{BaseURL: "http://unused", HTTP: http.DefaultClient}
	if _, err := c.FetchCVE(context.Background(), "../../etc/passwd"); err == nil {
		t.Error("expected rejection of invalid CVE id")
	}
}
