package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateSwap(t *testing.T) {
	mmdb, err := os.ReadFile("../../../build/data/dbip-asn-lite.mmdb")
	if err != nil {
		t.Skip("bundled data missing")
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(mmdb)
	zw.Close()
	list := "0.0.0.0 one.example\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "Dockport/test" {
			t.Errorf("user agent %q", r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/asn.mmdb.gz":
			w.Write(gz.Bytes())
		case "/list":
			w.Write([]byte(list))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	saved := Sources
	defer func() { Sources = saved }()
	Sources = []*Source{
		{ID: "geo-asn", Kind: "geo-asn", File: "dbip-asn-lite.mmdb", url: fixed(srv.URL + "/asn.mmdb.gz")},
		{ID: "malware", Kind: "list", Category: CatMalware, File: "malware.txt", url: fixed(srv.URL + "/list"), minItems: 1},
		{ID: "broken", Kind: "list", Category: CatAds, File: "broken.txt", url: fixed(srv.URL + "/missing"), minItems: 1},
	}
	db, _ := sql.Open("sqlite", ":memory:")
	defer db.Close()
	dir := t.TempDir()
	m, err := New(db, t.TempDir(), dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.Domain("one.example") != 0 {
		t.Fatal("no data expected before update")
	}
	res, err := m.Update(context.Background())
	t.Log(res)
	if err != nil {
		t.Fatal(err)
	}
	if m.Domain("x.one.example") != CatMalware || m.IP(netip.MustParseAddr("140.82.121.3")).ASN != 36459 {
		t.Fatal("update not applied")
	}
	st := m.Status()
	if st.Files[0].Origin != "downloaded" || st.Files[2].LastError == "" {
		t.Fatalf("state %+v / %+v", st.Files[0], st.Files[2])
	}
	time.Sleep(1100 * time.Millisecond) // new versioned file name
	list = "0.0.0.0 two.example\n"
	res, _ = m.Update(context.Background())
	t.Log(res)
	if m.Domain("one.example") != 0 || m.Domain("two.example") != CatMalware {
		t.Fatal("changed list not swapped in")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) != 2 { // one asn + one current list; old list removed
		t.Fatalf("files after cleanup: %v", files)
	}
	list = ""
	res, _ = m.Update(context.Background())
	t.Log(res)
	if m.Domain("two.example") != CatMalware {
		t.Fatal("empty (invalid) download must keep the previous copy")
	}
}
