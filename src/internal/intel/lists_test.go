package intel

import (
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestDomainSet(t *testing.T) {
	b := newBuilder()
	n, _ := b.Add(strings.NewReader(`! comment
||ads.example.com^
||tracker.net^$important
||path.example/x^
||wild*.example^
||mod.example^$denyallow=foo.com
@@||ok.tracker.net^
`), CatAds)
	if n != 3 {
		t.Fatalf("adblock entries %d", n)
	}
	b.Add(strings.NewReader("# hosts\n0.0.0.0 vortex.data.microsoft.com\n127.0.0.1 localhost\n0.0.0.0 tracker.net # dup\n"), CatTelemetry)
	b.Add(strings.NewReader("evil.example\n"), CatMalware)
	s := b.Build()
	cases := map[string]uint8{
		"ads.example.com":           CatAds,
		"x.ads.example.com.":        CatAds,
		"example.com":               0,
		"tracker.net":               CatAds | CatTelemetry,
		"a.tracker.net":             CatAds | CatTelemetry,
		"ok.tracker.net":            CatTelemetry, // ads exception, telemetry stays
		"VORTEX.data.microsoft.com": CatTelemetry,
		"localhost":                 0,
		"evil.example":              CatMalware,
		"notevil.example":           0,
		"mod.example":               0,
	}
	for name, want := range cases {
		if got := s.Lookup(name); got != want {
			t.Errorf("%s: got %b want %b", name, got, want)
		}
	}
}

func TestRealData(t *testing.T) {
	if _, err := os.Stat("../../../build/data"); err != nil {
		t.Skip("no downloaded data: run build/fetch-data.ps1")
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	m, err := New(db, "../../../build/data", t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("domains=%d heap=%.1f MB", m.Status().Domains, float64(after.HeapAlloc-before.HeapAlloc)/1e6)
	for _, f := range m.Status().Files {
		t.Logf("%-12s %-9s items=%d err=%q", f.Source.ID, f.Origin, f.Items, f.LastError)
		if f.Origin != "bundled" || f.LastError != "" {
			t.Errorf("%s not loaded", f.Source.ID)
		}
	}
	for ip, want := range map[string]string{"185.15.59.224": "AS14907", "140.82.121.3": "AS36459", "192.168.1.1": ""} {
		g := m.IP(netip.MustParseAddr(ip))
		t.Logf("%s → %+v", ip, g)
		if want != "" && fmt.Sprintf("AS%d", g.ASN) != want {
			t.Errorf("%s asn %d", ip, g.ASN)
		}
	}
	for _, d := range []string{"doubleclick.net", "vortex.data.microsoft.com", "www.wikipedia.org", "github.com"} {
		t.Logf("%s → %v", d, Names(m.Domain(d)))
	}
	if m.Domain("www.wikipedia.org") != 0 || m.Domain("github.com") != 0 {
		t.Error("false positive on popular site")
	}
}
