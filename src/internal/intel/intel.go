package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	updateEvery  = 7 * 24 * time.Hour
	maxDownload  = 64 << 20
	geoCacheSize = 4096
)

// Geo is what we know about an IP address.
type Geo struct {
	Country string `json:"country,omitempty"` // ISO 3166-1 alpha-2
	ASN     uint32 `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
}

// FileState describes the active copy of one source.
type FileState struct {
	Source    *Source   `json:"source"`
	Path      string    `json:"-"`
	Origin    string    `json:"origin"` // bundled | downloaded | missing
	Items     int       `json:"items"`
	Built     time.Time `json:"built,omitempty"`   // database build time (geo)
	Fetched   time.Time `json:"fetched,omitempty"` // download time
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256,omitempty"`
	LastError string    `json:"lastError,omitempty"`
}

// Manager holds the loaded data.
type Manager struct {
	bundledDir, dir string
	db              *sql.DB
	userAgent       string

	mu      sync.RWMutex
	country *maxminddb.Reader
	asn     *maxminddb.Reader
	domains *DomainSet
	files   map[string]*FileState

	cacheMu sync.Mutex
	cache   map[netip.Addr]Geo

	updMu      sync.Mutex // one update at a time
	updating   bool
	lastCheck  time.Time
	lastResult string
}

const schema = `CREATE TABLE IF NOT EXISTS intel_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);`

// New loads data. bundledDir holds the files shipped with the installer;
// dir (under ProgramData) holds downloaded updates, which win when present.
func New(db *sql.DB, bundledDir, dir, version string) (*Manager, error) {
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{bundledDir: bundledDir, dir: dir, db: db, userAgent: "Dockport/" + version,
		files: map[string]*FileState{}, cache: map[netip.Addr]Geo{}}
	if t, err := time.Parse(time.RFC3339, m.get("lastCheck")); err == nil {
		m.lastCheck = t
	}
	m.lastResult = m.get("lastResult")
	m.reload()
	return m, nil
}

func (m *Manager) get(k string) string {
	var v string
	_ = m.db.QueryRow(`SELECT value FROM intel_state WHERE key = ?`, k).Scan(&v)
	return v
}

func (m *Manager) set(k, v string) {
	_, _ = m.db.Exec(`INSERT OR REPLACE INTO intel_state (key, value) VALUES (?, ?)`, k, v)
}

// AutoUpdate reports whether weekly updates are enabled (default: on).
func (m *Manager) AutoUpdate() bool { return m.get("autoUpdate") != "0" }

// SetAutoUpdate turns weekly updates on or off.
func (m *Manager) SetAutoUpdate(on bool) {
	m.set("autoUpdate", map[bool]string{true: "1", false: "0"}[on])
}

// activePath returns the downloaded copy if recorded and present, else the bundled file.
func (m *Manager) activePath(s *Source) (string, string) {
	if name := m.get("file:" + s.ID); name != "" {
		p := filepath.Join(m.dir, filepath.Base(name))
		if _, err := os.Stat(p); err == nil {
			return p, "downloaded"
		}
	}
	p := filepath.Join(m.bundledDir, s.File)
	if _, err := os.Stat(p); err == nil {
		return p, "bundled"
	}
	return "", "missing"
}

// reload (re)opens all data files and swaps them in.
func (m *Manager) reload() {
	files := map[string]*FileState{}
	b := newBuilder()
	var country, asn *maxminddb.Reader
	for _, s := range Sources {
		st := &FileState{Source: s}
		files[s.ID] = st
		st.Path, st.Origin = m.activePath(s)
		st.LastError = m.get("err:" + s.ID)
		if st.Path == "" {
			continue
		}
		if fi, err := os.Stat(st.Path); err == nil {
			st.Size = fi.Size()
		}
		if t, err := time.Parse(time.RFC3339, m.get("fetched:"+s.ID)); err == nil && st.Origin == "downloaded" {
			st.Fetched = t
		}
		st.SHA256 = m.get("sha:" + s.ID)
		switch s.Kind {
		case "list":
			f, err := os.Open(st.Path)
			if err != nil {
				st.LastError = err.Error()
				continue
			}
			st.Items, err = b.Add(f, s.Category)
			f.Close()
			if err != nil {
				st.LastError = err.Error()
			}
			if fi, err := os.Stat(st.Path); err == nil && st.Fetched.IsZero() {
				st.Built = fi.ModTime()
			}
		default:
			r, err := maxminddb.Open(st.Path)
			if err != nil {
				st.LastError = err.Error()
				continue
			}
			st.Built = time.Unix(int64(r.Metadata.BuildEpoch), 0)
			st.Items = int(r.Metadata.NodeCount)
			if s.Kind == "geo-country" {
				country = r
			} else {
				asn = r
			}
		}
	}
	set := b.Build()
	m.mu.Lock()
	oldC, oldA := m.country, m.asn
	m.country, m.asn, m.domains, m.files = country, asn, set, files
	m.mu.Unlock()
	if oldC != nil {
		oldC.Close()
	}
	if oldA != nil {
		oldA.Close()
	}
	m.cacheMu.Lock()
	m.cache = map[netip.Addr]Geo{}
	m.cacheMu.Unlock()
	// Building the set allocates ~30 MB of short-lived map memory; hand it back
	// to Windows now instead of keeping it in the Go heap.
	b = nil
	debug.FreeOSMemory()
}

// Close releases the databases.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.country != nil {
		m.country.Close()
	}
	if m.asn != nil {
		m.asn.Close()
	}
}

func private(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// IP looks up country and ASN (cached).
func (m *Manager) IP(a netip.Addr) Geo {
	a = a.Unmap()
	if !a.IsValid() || private(a) {
		return Geo{}
	}
	m.cacheMu.Lock()
	if g, ok := m.cache[a]; ok {
		m.cacheMu.Unlock()
		return g
	}
	m.cacheMu.Unlock()
	var g Geo
	m.mu.RLock()
	if m.country != nil {
		var rec struct {
			Country struct {
				ISO string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if m.country.Lookup(a).Decode(&rec) == nil {
			g.Country = rec.Country.ISO
		}
	}
	if m.asn != nil {
		var rec struct {
			Num uint32 `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if m.asn.Lookup(a).Decode(&rec) == nil {
			g.ASN, g.Org = rec.Num, rec.Org
		}
	}
	m.mu.RUnlock()
	m.cacheMu.Lock()
	if len(m.cache) >= geoCacheSize {
		m.cache = map[netip.Addr]Geo{}
	}
	m.cache[a] = g
	m.cacheMu.Unlock()
	return g
}

// Domain returns the list categories of a domain.
func (m *Manager) Domain(name string) uint8 {
	m.mu.RLock()
	s := m.domains
	m.mu.RUnlock()
	return s.Lookup(name)
}

// Status is the API view.
type Status struct {
	Files      []*FileState `json:"files"`
	Domains    int          `json:"domains"`
	AutoUpdate bool         `json:"autoUpdate"`
	Updating   bool         `json:"updating"`
	LastCheck  time.Time    `json:"lastCheck,omitempty"`
	NextCheck  time.Time    `json:"nextCheck,omitempty"`
	LastResult string       `json:"lastResult,omitempty"`
}

// Status returns the data state.
func (m *Manager) Status() *Status {
	m.mu.RLock()
	s := &Status{Domains: m.domains.Len(), AutoUpdate: m.AutoUpdate()}
	for _, src := range Sources {
		c := *m.files[src.ID]
		s.Files = append(s.Files, &c)
	}
	m.mu.RUnlock()
	m.updMu.Lock()
	s.Updating, s.LastCheck, s.LastResult = m.updating, m.lastCheck, m.lastResult
	m.updMu.Unlock()
	if s.AutoUpdate {
		s.NextCheck = m.nextCheck()
	}
	return s
}

func (m *Manager) nextCheck() time.Time {
	if m.lastCheck.IsZero() {
		// Bundled data is fresh at install time: first check one week after first start.
		first := m.get("firstStart")
		t, err := time.Parse(time.RFC3339, first)
		if err != nil {
			t = time.Now()
			m.set("firstStart", t.Format(time.RFC3339))
		}
		return t.Add(updateEvery)
	}
	return m.lastCheck.Add(updateEvery)
}

// Run schedules weekly updates until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if m.AutoUpdate() && time.Now().After(m.nextCheck()) {
			_, _ = m.Update(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ErrBusy is returned when an update is already running.
var ErrBusy = errors.New("güncelleme zaten sürüyor")

// Update downloads every source, validates it and swaps it in. Sources that
// fail keep their current copy.
func (m *Manager) Update(ctx context.Context) (string, error) {
	m.updMu.Lock()
	if m.updating {
		m.updMu.Unlock()
		return "", ErrBusy
	}
	m.updating = true
	m.updMu.Unlock()
	defer func() { m.updMu.Lock(); m.updating = false; m.updMu.Unlock() }()

	client := &http.Client{Timeout: 2 * time.Minute}
	var ok, unchanged, failed []string
	for _, s := range Sources {
		changed, err := m.fetch(ctx, client, s)
		switch {
		case err != nil:
			failed = append(failed, s.ID)
			m.set("err:"+s.ID, err.Error())
		case changed:
			ok = append(ok, s.ID)
			m.set("err:"+s.ID, "")
		default:
			unchanged = append(unchanged, s.ID)
			m.set("err:"+s.ID, "")
		}
	}
	m.reload()
	m.cleanup()
	res := fmt.Sprintf("%d güncellendi, %d değişmedi, %d hata", len(ok), len(unchanged), len(failed))
	if len(failed) > 0 {
		res += " (" + strings.Join(failed, ", ") + ")"
	}
	now := time.Now()
	m.updMu.Lock()
	m.lastCheck, m.lastResult = now, res
	m.updMu.Unlock()
	m.set("lastCheck", now.Format(time.RFC3339))
	m.set("lastResult", res)
	if len(failed) == len(Sources) {
		return res, errors.New(res)
	}
	return res, nil
}

// fetch downloads one source into a new versioned file. Returns false when the
// content is identical to the active copy.
func (m *Manager) fetch(ctx context.Context, client *http.Client, s *Source) (bool, error) {
	var body []byte
	var lastErr error
	for _, u := range s.url(time.Now()) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("User-Agent", m.userAgent)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
			continue
		}
		if err != nil {
			lastErr = err
			continue
		}
		if len(b) > maxDownload {
			return false, errors.New("dosya çok büyük")
		}
		body, lastErr = b, nil
		break
	}
	if lastErr != nil {
		return false, lastErr
	}
	if strings.HasSuffix(s.File, ".mmdb") {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return false, fmt.Errorf("gzip: %w", err)
		}
		body, err = io.ReadAll(io.LimitReader(zr, 4*maxDownload))
		if err != nil {
			return false, fmt.Errorf("gzip: %w", err)
		}
		r, err := maxminddb.OpenBytes(body)
		if err != nil {
			return false, fmt.Errorf("geçersiz veritabanı: %w", err)
		}
		wantType := map[string]string{"geo-country": "DBIP-Country-Lite", "geo-asn": "DBIP-ASN-Lite"}[s.Kind]
		if !strings.HasPrefix(r.Metadata.DatabaseType, wantType) {
			r.Close()
			return false, fmt.Errorf("beklenmeyen veritabanı türü %q", r.Metadata.DatabaseType)
		}
		r.Close()
	} else {
		n, err := newBuilder().Add(bytes.NewReader(body), s.Category)
		if err != nil {
			return false, err
		}
		if n < s.minItems {
			return false, fmt.Errorf("liste beklenenden küçük (%d kayıt)", n)
		}
	}
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	m.set("fetched:"+s.ID, time.Now().Format(time.RFC3339))
	if cur, origin := m.activePath(s); origin != "missing" {
		if old, err := os.ReadFile(cur); err == nil {
			o := sha256.Sum256(old)
			if hex.EncodeToString(o[:]) == hexSum {
				return false, nil
			}
		}
	}
	name := fmt.Sprintf("%s-%d%s", s.ID, time.Now().Unix(), filepath.Ext(s.File))
	tmp := filepath.Join(m.dir, name+".tmp")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, filepath.Join(m.dir, name)); err != nil {
		os.Remove(tmp)
		return false, err
	}
	m.set("file:"+s.ID, name)
	m.set("sha:"+s.ID, hexSum)
	return true, nil
}

// cleanup removes downloaded files that are no longer active (old versions
// stay mapped until reload closes them, so this runs after reload).
func (m *Manager) cleanup() {
	active := map[string]bool{}
	for _, s := range Sources {
		active[m.get("file:"+s.ID)] = true
	}
	entries, _ := os.ReadDir(m.dir)
	for _, e := range entries {
		if !e.IsDir() && !active[e.Name()] {
			_ = os.Remove(filepath.Join(m.dir, e.Name()))
		}
	}
}

// TopDomains summarizes list hits for a set of (domain, count) pairs.
type Hit struct {
	Domain     string   `json:"domain"`
	Count      int      `json:"count"`
	Categories []string `json:"categories"`
	Apps       []string `json:"apps,omitempty"`
}

// SortHits orders by count.
func SortHits(h []*Hit) {
	sort.Slice(h, func(i, j int) bool { return h[i].Count > h[j].Count || h[i].Count == h[j].Count && h[i].Domain < h[j].Domain })
}
