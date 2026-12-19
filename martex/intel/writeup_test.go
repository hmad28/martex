package intel

import "testing"

func TestParseWriteupHappyPath(t *testing.T) {
	out := []byte("Sure, here is the JSON:\n```json\n" +
		`{"title":"IDOR in invoice export","vuln_class":"IDOR",` +
		`"targets":["/api/invoices/{id}"],"techniques":["swap id"],` +
		`"payloads":["GET /api/invoices/2"],"impact":"read other tenants",` +
		`"aliases":["CVE-2024-0001"],"references":["https://example.com/wu"]}` +
		"\n```\nHope that helps!")
	r, err := ParseWriteup(out)
	if err != nil {
		t.Fatalf("ParseWriteup: %v", err)
	}
	if r.Title != "IDOR in invoice export" {
		t.Errorf("title = %q", r.Title)
	}
	if r.VulnClass != "idor" { // normalized to lowercase
		t.Errorf("vuln_class = %q, want idor", r.VulnClass)
	}
	if len(r.Aliases) != 1 || r.Aliases[0] != "CVE-2024-0001" {
		t.Errorf("aliases = %v", r.Aliases)
	}
	if r.ContentHash() == "" {
		t.Error("empty content hash")
	}
}

func TestParseWriteupCanonicalDeterministic(t *testing.T) {
	// Same content, different key order + an extra junk key the model added.
	a := []byte(`{"vuln_class":"xss","title":"T","targets":["a","b"],"impact":"x"}`)
	b := []byte(`prefix {"title":"T","impact":"x","targets":["a","b"],` +
		`"vuln_class":"XSS","chatter":"ignore me"} suffix`)
	ra, err := ParseWriteup(a)
	if err != nil {
		t.Fatalf("a: %v", err)
	}
	rb, err := ParseWriteup(b)
	if err != nil {
		t.Fatalf("b: %v", err)
	}
	if ra.ContentHash() != rb.ContentHash() {
		t.Errorf("hashes differ: %s vs %s", ra.ContentHash(), rb.ContentHash())
	}
}

func TestParseWriteupRequiredFields(t *testing.T) {
	cases := map[string][]byte{
		"no title":      []byte(`{"vuln_class":"idor"}`),
		"no vuln_class": []byte(`{"title":"T"}`),
		"blank title":   []byte(`{"title":"  ","vuln_class":"idor"}`),
	}
	for name, in := range cases {
		if _, err := ParseWriteup(in); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestParseWriteupNoJSON(t *testing.T) {
	if _, err := ParseWriteup([]byte("the model refused, no json here")); err == nil {
		t.Error("expected error for missing JSON object")
	}
}

func TestExtractJSONObjectBraceInString(t *testing.T) {
	// A brace inside a string value must not end the object early.
	in := []byte(`junk {"title":"a } b","vuln_class":"ssrf"} trailing {not json`)
	obj, err := extractJSONObject(in)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if string(obj) != `{"title":"a } b","vuln_class":"ssrf"}` {
		t.Errorf("got %q", obj)
	}
}

func TestWriteupKey(t *testing.T) {
	r := &WriteupRecord{Canonical: []byte(`{"title":"T"}`)}
	if got := r.Key("https://ex.com/wu"); got != "https://ex.com/wu" {
		t.Errorf("url key = %q", got)
	}
	k := r.Key("")
	if len(k) != len("writeup:")+16 || k[:8] != "writeup:" {
		t.Errorf("content key = %q", k)
	}
}
