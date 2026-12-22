//go:build windows

package core

import (
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"dockport/internal/firewall"
	"dockport/internal/monitor"
	"dockport/internal/tracker"
)

// explainFlows adds the deciding firewall rule to live connections.
func (c *Core) explainFlows(fs []*tracker.Flow) []*tracker.Flow {
	if c.FW == nil {
		return fs
	}
	for _, f := range fs {
		f.Verdict = c.FW.Explain(f.Process.Path, f.Remote.Addr(), f.Domain, f.Direction == monitor.Inbound)
	}
	return fs
}

// BlockedView is a blocked attempt with domain and location.
type BlockedView struct {
	*firewall.Blocked
	Domain  string `json:"domain,omitempty"`
	Country string `json:"country,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
}

// Activity is connection counts per time bucket (for the chart).
type Activity struct {
	Start   time.Time `json:"start"`
	Bucket  int       `json:"bucketSeconds"`
	Allowed []int     `json:"allowed"` // new connections (not loopback)
	Blocked []int     `json:"blocked"` // attempts stopped by Dockport
}

func (c *Core) routesActivity(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/firewall/blocked", func(w http.ResponseWriter, r *http.Request) {
		out := []*BlockedView{}
		if c.FW == nil {
			writeJSON(w, out)
			return
		}
		since := parseTime(r.URL.Query().Get("since"))
		if since.IsZero() {
			since = time.Now().Add(-time.Hour)
		}
		for _, b := range c.FW.BlockedList(since) {
			v := &BlockedView{Blocked: b}
			if b.RemoteIP.IsValid() {
				v.Domain = c.Tracker.DomainOf(b.RemoteIP)
				if c.Intel != nil {
					g := c.Intel.IP(b.RemoteIP)
					v.Country, v.ASN, v.Org = g.Country, g.ASN, g.Org
				}
			}
			out = append(out, v)
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /api/v1/activity", func(w http.ResponseWriter, r *http.Request) {
		min, _ := strconv.Atoi(r.URL.Query().Get("minutes"))
		if min <= 0 || min > 60 {
			min = 10
		}
		const bucket = 10
		n := min * 60 / bucket
		now := time.Now().Truncate(bucket * time.Second).Add(bucket * time.Second)
		start := now.Add(-time.Duration(n*bucket) * time.Second)
		a := &Activity{Start: start, Bucket: bucket, Allowed: make([]int, n), Blocked: make([]int, n)}
		idx := func(t time.Time) int {
			i := int(t.Sub(start) / (bucket * time.Second))
			if i < 0 || i >= n {
				return -1
			}
			return i
		}
		if rows, err := c.DB.SQL().Query(`SELECT started FROM connections WHERE started >= ? AND remote_ip NOT IN ('127.0.0.1', '::1')`, start.UnixMilli()); err == nil {
			for rows.Next() {
				var ms int64
				if rows.Scan(&ms) == nil {
					if i := idx(time.UnixMilli(ms)); i >= 0 {
						a.Allowed[i]++
					}
				}
			}
			rows.Close()
		}
		// Live flows not yet written to the database.
		for _, f := range c.Tracker.Flows() {
			if f.ID == 0 && !f.Remote.Addr().IsLoopback() && f.Remote.Addr() != (netip.Addr{}) {
				if i := idx(f.Started); i >= 0 {
					a.Allowed[i]++
				}
			}
		}
		if c.FW != nil {
			for _, b := range c.FW.BlockedList(start) {
				if i := idx(b.Time); i >= 0 {
					a.Blocked[i] += b.Count
				}
			}
		}
		writeJSON(w, a)
	})
}
