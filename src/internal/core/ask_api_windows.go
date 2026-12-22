//go:build windows

package core

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"dockport/internal/firewall"
	"dockport/internal/intel"
	"dockport/internal/tracker"
)

// ---- notifications ----
//
// The service runs in session 0 and cannot show anything on the desktop. It
// keeps a small in-memory list of notable events; the tray part of
// dockport-ui (running in the user's session) polls it and shows Windows
// notifications. Nothing leaves the machine.

// Notice is one notification.
type Notice struct {
	Seq   int64     `json:"seq"`
	Time  time.Time `json:"time"`
	Kind  string    `json:"kind"` // prompt | threat
	Title string    `json:"title"`
	Body  string    `json:"body"`
	Route string    `json:"route"` // UI page to open, e.g. "#/firewall"
}

type notifier struct {
	mu     sync.Mutex
	seq    int64
	ring   []*Notice
	threat map[string]time.Time // domain -> last notice
}

const (
	noticeRing   = 100
	threatRepeat = 6 * time.Hour
)

func (n *notifier) add(kind, title, body, route string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seq++
	n.ring = append(n.ring, &Notice{Seq: n.seq, Time: time.Now(), Kind: kind, Title: title, Body: body, Route: route})
	if len(n.ring) > noticeRing {
		n.ring = n.ring[len(n.ring)-noticeRing:]
	}
}

func (n *notifier) after(seq int64) (int64, []*Notice) {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []*Notice{}
	for _, e := range n.ring {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return n.seq, out
}

func (c *Core) onPrompt(p *firewall.Prompt) {
	body := "Kuralı olmadığı için bağlantısı durduruldu."
	if p.Remote != "" {
		body = "Hedef " + p.Remote + ". " + body
		if ap, err := netip.ParseAddrPort(p.Remote); err == nil && c.Intel != nil {
			if g := c.Intel.IP(ap.Addr()); g.Org != "" {
				body = "Hedef " + p.Remote + " (" + g.Org + "). Kuralı olmadığı için bağlantısı durduruldu."
			}
		}
	}
	c.notes.add("prompt", p.Name+" internete bağlanmak istiyor", body+" İzin vermek veya engellemek için tıklayın.", "#/firewall")
}

// onDNSRecord runs on the ETW thread with the tracker lock held: cheap only.
func (c *Core) onDNSRecord(rec *tracker.DNSRecord) {
	if c.Intel == nil {
		return
	}
	cat := c.Intel.Domain(rec.Domain)
	for _, n := range rec.CNAMEs {
		cat |= c.Intel.Domain(n)
	}
	if cat&(intel.CatMalware|intel.CatPhishing) == 0 {
		return
	}
	n := &c.notes
	n.mu.Lock()
	last, seen := n.threat[rec.Domain]
	if seen && time.Since(last) < threatRepeat {
		n.mu.Unlock()
		return
	}
	n.threat[rec.Domain] = time.Now()
	n.mu.Unlock()
	what := "zararlı yazılım"
	if cat&intel.CatMalware == 0 {
		what = "oltalama"
	}
	app := rec.Process.Name
	if app == "" {
		app = "Bir uygulama"
	}
	c.notes.add("threat", "Riskli domain sorgulandı",
		app+", "+what+" listesindeki "+rec.Domain+" adresini sorguladı. Engellemek için tıklayın.", "#/lists")
}

// askSeed: programs that would lose internet access when ask mode starts:
// those online now and those that used the network in the last 7 days.
func (c *Core) askSeed() []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		k := strings.ToLower(p)
		if p != "" && !seen[k] {
			seen[k] = true
			out = append(out, p)
		}
	}
	for _, f := range c.Tracker.Flows() {
		if f.Remote.Addr().IsLoopback() {
			continue
		}
		add(f.Process.Path)
	}
	if us, err := c.DB.Usage(time.Now().Add(-7 * 24 * time.Hour)); err == nil {
		for _, u := range us {
			add(u.Path)
		}
	}
	return out
}

func (c *Core) routesAsk(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/notifications", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		seq, list := c.notes.after(after)
		writeJSON(w, map[string]any{"seq": seq, "notices": list})
	})
	mux.HandleFunc("GET /api/v1/firewall/ask", func(w http.ResponseWriter, r *http.Request) {
		if c.FW == nil {
			writeJSON(w, map[string]any{"enabled": false, "prompts": []any{}, "error": c.fwErr})
			return
		}
		writeJSON(w, c.FW.AskStatus())
	})
	mux.HandleFunc("POST /api/v1/firewall/ask", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Enabled bool `json:"enabled"`
			Seed    bool `json:"seed"`
		}
		if err := decode(r, &in); err != nil {
			jsonError(w, err, 400)
			return
		}
		var seed []string
		if in.Enabled && in.Seed {
			seed = c.askSeed()
		}
		n, err := c.FW.SetAsk(in.Enabled, seed)
		if err != nil {
			jsonError(w, err, 500)
			return
		}
		writeJSON(w, map[string]any{"seeded": n, "ask": c.FW.AskStatus()})
	}))
	mux.HandleFunc("POST /api/v1/firewall/ask/auto", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Enabled bool `json:"enabled"`
		}
		if err := decode(r, &in); err != nil {
			jsonError(w, err, 400)
			return
		}
		if err := c.FW.SetAskAuto(in.Enabled); err != nil {
			jsonError(w, err, 500)
			return
		}
		writeJSON(w, c.FW.AskStatus())
	}))
	mux.HandleFunc("POST /api/v1/firewall/ask/dismiss", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Path string `json:"path"`
		}
		if err := decode(r, &in); err != nil {
			jsonError(w, err, 400)
			return
		}
		c.FW.DismissPrompt(in.Path)
		writeJSON(w, map[string]bool{"ok": true})
	}))
}
