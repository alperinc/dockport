package intel

import (
	"fmt"
	"time"
)

// Source is one downloadable data file. URLs are fixed here; Dockport never
// downloads anything else and sends no identifying data (generic User-Agent,
// no cookies, no query parameters beyond the public file name).
type Source struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // list | geo-country | geo-asn
	Category uint8  `json:"-"`
	Cat      string `json:"category,omitempty"`
	Name     string `json:"name"`
	File     string `json:"file"` // file name in the bundled data directory
	License  string `json:"license"`
	Homepage string `json:"homepage"`
	url      func(now time.Time) []string
	minItems int // sanity check for downloads
}

func fixed(u string) func(time.Time) []string { return func(time.Time) []string { return []string{u} } }

// dbip returns this month's and last month's file (published at month start).
func dbip(kind string) func(time.Time) []string {
	return func(now time.Time) []string {
		prev := now.AddDate(0, -1, 0)
		return []string{
			fmt.Sprintf("https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz", kind, now.UTC().Format("2006-01")),
			fmt.Sprintf("https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz", kind, prev.UTC().Format("2006-01")),
		}
	}
}

// Sources lists every data file Dockport uses.
var Sources = []*Source{
	{ID: "geo-country", Kind: "geo-country", Name: "DB-IP IP to Country Lite", File: "dbip-country-lite.mmdb",
		License: "CC BY 4.0 — IP Geolocation by DB-IP", Homepage: "https://db-ip.com", url: dbip("country")},
	{ID: "geo-asn", Kind: "geo-asn", Name: "DB-IP IP to ASN Lite", File: "dbip-asn-lite.mmdb",
		License: "CC BY 4.0 — IP Geolocation by DB-IP", Homepage: "https://db-ip.com", url: dbip("asn")},
	{ID: "ads", Kind: "list", Category: CatAds, Cat: "ads", Name: "AdGuard DNS filter", File: "ads-adguard-dns.txt",
		License: "GPL-3.0", Homepage: "https://github.com/AdguardTeam/AdGuardSDNSFilter",
		url: fixed("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"), minItems: 10000},
	{ID: "telemetry", Kind: "list", Category: CatTelemetry, Cat: "telemetry", Name: "WindowsSpyBlocker (spy)", File: "telemetry-windowsspyblocker.txt",
		License: "MIT", Homepage: "https://github.com/crazy-max/WindowsSpyBlocker",
		url: fixed("https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt"), minItems: 50},
	{ID: "malware", Kind: "list", Category: CatMalware, Cat: "malware", Name: "Malicious Hosts Blocklist (URLhaus)", File: "malware-urlhaus.txt",
		License: "CC0 (URLhaus: CC0)", Homepage: "https://gitlab.com/malware-filter/urlhaus-filter",
		url: fixed("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"), minItems: 100},
	{ID: "phishing", Kind: "list", Category: CatPhishing, Cat: "phishing", Name: "Phishing Hosts Blocklist", File: "phishing.txt",
		License: "CC BY-SA 4.0 (OpenPhish, PhishTank, IPThreat)", Homepage: "https://gitlab.com/malware-filter/phishing-filter",
		url: fixed("https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt"), minItems: 100},
}
