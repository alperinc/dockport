//go:build windows

package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"dockport/internal/history"
	"dockport/internal/report"
	"dockport/internal/ui"
)

// apiHandler serves the read-only local API.
//
// Protection (stage 2): loopback-only listener, Host header must be a loopback
// name (prevents DNS rebinding), and requests carrying an Origin header are
// rejected (prevents web pages from reading data cross-origin). A per-user
// token follows together with write endpoints (firewall, stage 4).
func (c *Core) apiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", c.handleStatus)
	mux.HandleFunc("GET /api/v1/connections", c.handleConnections)
	mux.HandleFunc("GET /api/v1/dns", c.handleDNS)
	mux.HandleFunc("GET /api/v1/history/connections", c.handleHistoryConnections)
	mux.HandleFunc("GET /api/v1/history/dns", c.handleHistoryDNS)
	mux.HandleFunc("GET /api/v1/usage", c.handleUsage)
	mux.HandleFunc("GET /api/v1/export/{kind}", c.handleExport)
	c.routesFirewall(mux)
	c.routesIntel(mux)
	c.routesAsk(mux)
	c.routesActivity(mux)
	c.routesAppInfo(mux)
	mux.Handle("GET /", ui.Handler())
	return guard(mux)
}

func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" && host != "[::1]" && host != "::1" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !(sameOrigin(o) && r.Method != http.MethodGet) {
			http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func (c *Core) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"version":     Version,
		"started":     c.Started,
		"uptimeSec":   int(time.Since(c.Started).Seconds()),
		"etwSession":  SessionName,
		"liveFlows":   len(c.Tracker.Flows()),
		"netEvents":   c.Tracker.Stats.NetEvents.Load(),
		"dnsEvents":   c.Tracker.Stats.DNSEvents.Load(),
		"parseErrors": c.Tracker.Stats.ParseErrors.Load(),
	})
}

func (c *Core) handleConnections(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, c.explainFlows(c.enrichFlows(c.Tracker.Flows())))
}

func (c *Core) handleDNS(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, c.enrichDNS(c.Tracker.RecentDNS(n)))
}

// parseTime accepts RFC3339 or a relative duration like "2h" (meaning now-2h).
func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-d)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

func queryFrom(r *http.Request) history.Query {
	v := r.URL.Query()
	n, _ := strconv.Atoi(v.Get("limit"))
	return history.Query{
		Text:      strings.TrimSpace(v.Get("q")),
		Since:     parseTime(v.Get("since")),
		Until:     parseTime(v.Get("until")),
		Protocol:  v.Get("proto"),
		Direction: v.Get("dir"),
		Limit:     n,
	}
}

func (c *Core) handleHistoryConnections(w http.ResponseWriter, r *http.Request) {
	res, err := c.DB.SearchConnections(queryFrom(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, c.enrichFlows(res))
}

func (c *Core) handleHistoryDNS(w http.ResponseWriter, r *http.Request) {
	res, err := c.DB.SearchDNS(queryFrom(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, c.enrichDNS(res))
}

func (c *Core) handleUsage(w http.ResponseWriter, r *http.Request) {
	since := parseTime(r.URL.Query().Get("since"))
	if since.IsZero() {
		since = time.Now().Add(-24 * time.Hour)
	}
	res, err := c.DB.Usage(since)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

// handleExport serves downloadable reports:
// /api/v1/export/{live|connections|dns|usage}?format=json|csv&q=&since=&until=&proto=&dir=&limit=
func (c *Core) handleExport(w http.ResponseWriter, r *http.Request) {
	f, err := report.ParseFormat(r.URL.Query().Get("format"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	kind := r.PathValue("kind")
	switch kind {
	case "live", "connections", "dns", "usage":
	default:
		http.Error(w, "bilinmeyen rapor türü", http.StatusNotFound)
		return
	}
	q := queryFrom(r)
	if q.Limit == 0 {
		q.Limit = 10000
	}
	name := fmt.Sprintf("dockport-%s-%s.%s", kind, time.Now().Format("20060102-150405"), f)
	w.Header().Set("Content-Type", f.ContentType())
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	switch kind {
	case "live":
		err = report.Flows(w, f, c.enrichFlows(c.Tracker.Flows()))
	case "connections":
		res, e := c.DB.SearchConnections(q)
		if e != nil {
			err = e
			break
		}
		err = report.Flows(w, f, c.enrichFlows(res))
	case "dns":
		res, e := c.DB.SearchDNS(q)
		if e != nil {
			err = e
			break
		}
		err = report.DNS(w, f, c.enrichDNS(res))
	case "usage":
		since := q.Since
		if since.IsZero() {
			since = time.Now().Add(-24 * time.Hour)
		}
		res, e := c.DB.Usage(since)
		if e != nil {
			err = e
			break
		}
		err = report.Usage(w, f, res)
	default:
		http.Error(w, "bilinmeyen rapor türü", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
