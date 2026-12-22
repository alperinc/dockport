//go:build windows

package core

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"dockport/internal/intel"
	"dockport/internal/tracker"
)

// bundledDataDir is "data" next to the executable (installed by the MSI), or
// build\data in a development checkout (bin\dockport.exe).
func bundledDataDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	dir := filepath.Dir(exe)
	for _, d := range []string{filepath.Join(dir, "data"), filepath.Join(dir, "..", "build", "data")} {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return d
		}
	}
	return filepath.Join(dir, "data")
}

func (c *Core) enrichFlows(fs []*tracker.Flow) []*tracker.Flow {
	if c.Intel == nil {
		return fs
	}
	for _, f := range fs {
		g := c.Intel.IP(f.Remote.Addr())
		f.Country, f.ASN, f.Org = g.Country, g.ASN, g.Org
		if f.Domain != "" {
			f.Lists = intel.Names(c.Intel.Domain(f.Domain))
		}
	}
	return fs
}

func (c *Core) dnsLists(r *tracker.DNSRecord) []string {
	mask := c.Intel.Domain(r.Domain)
	for _, n := range r.CNAMEs {
		mask |= c.Intel.Domain(n)
	}
	return intel.Names(mask)
}

// enrichDNS returns annotated copies (live records are shared with the tracker).
func (c *Core) enrichDNS(rs []*tracker.DNSRecord) []*tracker.DNSRecord {
	if c.Intel == nil {
		return rs
	}
	out := make([]*tracker.DNSRecord, len(rs))
	for i, r := range rs {
		cp := *r
		cp.Lists = c.dnsLists(r)
		out[i] = &cp
	}
	return out
}

func (c *Core) routesIntel(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/intel", func(w http.ResponseWriter, r *http.Request) {
		if c.Intel == nil {
			jsonError(w, errors.New("istihbarat verisi yüklenemedi: "+c.intelErr), 503)
			return
		}
		writeJSON(w, c.Intel.Status())
	})
	// Domains from the DNS history that are on a list, with counts and apps.
	mux.HandleFunc("GET /api/v1/intel/hits", func(w http.ResponseWriter, r *http.Request) {
		if c.Intel == nil {
			writeJSON(w, []any{})
			return
		}
		q := queryFrom(r)
		if q.Since.IsZero() {
			q.Since = time.Now().Add(-24 * time.Hour)
		}
		q.Text, q.Limit = "", 1<<30
		recs, err := c.DB.SearchDNS(q)
		if err != nil {
			jsonError(w, err, 500)
			return
		}
		cat := r.URL.Query().Get("category")
		hits := map[string]*intel.Hit{}
		apps := map[string]map[string]bool{}
		for _, rec := range recs {
			l := c.dnsLists(rec)
			if len(l) == 0 || (cat != "" && !contains(l, cat)) {
				continue
			}
			h := hits[rec.Domain]
			if h == nil {
				h = &intel.Hit{Domain: rec.Domain, Categories: l}
				hits[rec.Domain] = h
				apps[rec.Domain] = map[string]bool{}
			}
			h.Count++
			if n := rec.Process.Name; n != "" {
				apps[rec.Domain][n] = true
			}
		}
		out := make([]*intel.Hit, 0, len(hits))
		for d, h := range hits {
			for a := range apps[d] {
				h.Apps = append(h.Apps, a)
			}
			sort.Strings(h.Apps)
			out = append(out, h)
		}
		intel.SortHits(out)
		writeJSON(w, out)
	})
	mux.HandleFunc("POST /api/v1/intel/update", c.requireIntelToken(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		res, err := c.Intel.Update(ctx)
		if err != nil {
			jsonError(w, err, 502)
			return
		}
		writeJSON(w, map[string]string{"result": res})
	}))
	mux.HandleFunc("POST /api/v1/intel/settings", c.requireIntelToken(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			AutoUpdate *bool `json:"autoUpdate"`
		}
		if err := decode(r, &in); err != nil {
			jsonError(w, err, 400)
			return
		}
		if in.AutoUpdate != nil {
			c.Intel.SetAutoUpdate(*in.AutoUpdate)
		}
		writeJSON(w, c.Intel.Status())
	}))
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// requireIntelToken: same token check as the firewall, but needs Intel.
func (c *Core) requireIntelToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c.Intel == nil {
			jsonError(w, errors.New("istihbarat verisi yok"), 503)
			return
		}
		c.checkToken(next)(w, r)
	}
}
