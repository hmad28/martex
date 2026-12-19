package intel

// OSV feed identity. The source row is seeded at startup so a fresh install
// shows the feed, and an operator-triggered sync populates it.
const (
	OSVSourceKind = "osv"
	OSVSourceName = "OSV.dev"
	OSVSourceURL  = osvBaseURL
)

// NVD feed identity. NIST is authoritative for CVE records. Synced per-id via a
// watch-list (like OSV); records are namespaced "nvd:CVE-…" (see nvd.go).
const (
	NVDSourceKind = "nvd"
	NVDSourceName = "NVD"
	NVDSourceURL  = nvdBaseURL
)

// CISA KEV feed identity. CISA is authoritative for in-the-wild exploitation,
// so the source is trusted. Synced in bulk via KEVIngester, not a watch-list.
const (
	KEVSourceKind = "kev"
	KEVSourceName = "CISA KEV"
	KEVSourceURL  = kevCatalogURL
)

// Research write-up source. Write-ups are untrusted public research, so the
// source is quarantined (blueprint 5.1): records land for human review, not as
// authoritative intel. It has no feed URL and no automatic sync — records are
// added one at a time via the write-up extraction handler.
const (
	ResearchSourceKind  = "research"
	ResearchSourceName  = "Community Write-ups"
	ResearchSourceTrust = "quarantine"
)

// DefaultOSVWatchlist is a small starter set of well-known advisories, so a
// single "Sync now" brings real records into an empty catalog. All are native
// OSV record ids (GHSA) that resolve via /v1/vulns/{id} and carry CVE aliases.
//
// shortcut: a fixed list, not discovery. It keeps these advisories fresh but
// does not find new ones; replace with OSV bulk-export ingestion when the
// catalog needs full coverage.
var DefaultOSVWatchlist = []string{
	"GHSA-jfh8-c2jp-5v3q", // Log4Shell (CVE-2021-44228)
	"GHSA-7rjr-3q55-vv33", // log4j 2.15 bypass (CVE-2021-45046)
	"GHSA-p6xc-xr62-6r2g", // log4j 1.x JMSSink (CVE-2021-4104)
	"GHSA-jf85-cpcp-j695", // lodash prototype pollution (CVE-2019-10744)
	"GHSA-35jh-r3h4-6jhm", // lodash command injection (CVE-2021-23337)
	"GHSA-vh95-rmgr-6w4m", // minimist prototype pollution (CVE-2020-7598)
	"GHSA-hrpp-h998-j3pp", // qs prototype pollution (CVE-2022-24999)
	"GHSA-qq89-hq3f-393p", // qs DoS (CVE-2017-1000048)
}
