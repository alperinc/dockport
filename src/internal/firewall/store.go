package firewall

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const schema = `
CREATE TABLE IF NOT EXISTS fw_rules (
	id        INTEGER PRIMARY KEY AUTOINCREMENT, -- ids are never reused (undo restores by id)
	kind      TEXT NOT NULL,
	target    TEXT NOT NULL,
	action    TEXT NOT NULL,
	direction TEXT NOT NULL,
	enabled   INTEGER NOT NULL,
	note      TEXT NOT NULL DEFAULT '',
	created   INTEGER NOT NULL,
	updated   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fw_changes (
	id      INTEGER PRIMARY KEY,
	time    INTEGER NOT NULL,
	op      TEXT NOT NULL,   -- create | update | delete | toggle | import | undo
	rule_id INTEGER,
	before  TEXT,            -- JSON (rule, rule list or bool)
	after   TEXT,
	undone  INTEGER NOT NULL DEFAULT 0,
	summary TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS fw_settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Rule kinds, actions and directions.
const (
	KindApp    = "app"
	KindIP     = "ip"
	KindDomain = "domain"

	ActionBlock   = "block"
	ActionLANOnly = "lan-only" // app may only reach local/private networks
	ActionAllow   = "allow"    // app passes ask mode (outbound)

	DirOut  = "out"
	DirIn   = "in"
	DirBoth = "both"
)

// Rule is a user rule. Runtime fields are filled by the manager.
type Rule struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	Action    string    `json:"action"`
	Direction string    `json:"direction"`
	Enabled   bool      `json:"enabled"`
	Note      string    `json:"note,omitempty"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`

	// Runtime state (not stored).
	Filters     int      `json:"filters"`               // filters verified present in the WFP engine
	ResolvedIPs []string `json:"resolvedIps,omitempty"` // domain rules
	Error       string   `json:"error,omitempty"`
}

// Change is one journal entry.
type Change struct {
	ID      int64     `json:"id"`
	Time    time.Time `json:"time"`
	Op      string    `json:"op"`
	RuleID  int64     `json:"ruleId,omitempty"`
	Summary string    `json:"summary"`
	Undone  bool      `json:"undone"`
}

var domainRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$`)

// Normalize validates a rule and fills defaults. selfPath is Dockport's own
// executable, which may not be blocked (the UI talks to it over loopback).
func Normalize(r *Rule, selfPath string) error {
	r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
	r.Target = strings.TrimSpace(r.Target)
	if r.Action == "" {
		r.Action = ActionBlock
	}
	if r.Direction == "" {
		r.Direction = DirOut
	}
	switch r.Direction {
	case DirOut, DirIn, DirBoth:
	default:
		return fmt.Errorf("geçersiz yön %q", r.Direction)
	}
	switch r.Action {
	case ActionBlock:
	case ActionLANOnly:
		if r.Kind != KindApp {
			return errors.New("'yalnızca yerel ağ' yalnızca uygulama kurallarında kullanılabilir")
		}
	case ActionAllow:
		if r.Kind != KindApp {
			return errors.New("'izin ver' yalnızca uygulama kurallarında kullanılabilir")
		}
		r.Direction = DirOut // ask mode only judges outbound connections
	default:
		return fmt.Errorf("geçersiz eylem %q", r.Action)
	}
	switch r.Kind {
	case KindApp:
		p := filepath.Clean(r.Target)
		if !filepath.IsAbs(p) || !strings.EqualFold(filepath.Ext(p), ".exe") {
			return errors.New("uygulama için .exe dosyasının tam yolunu girin")
		}
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			return fmt.Errorf("dosya bulunamadı: %s", p)
		}
		if protectedApp(p) {
			return fmt.Errorf("%s bir Windows sistem bileşeni; engellenmesi DNS, güncelleme ve ağ servislerini durdurur. Bunun yerine IP veya domain kuralı kullanın", filepath.Base(p))
		}
		if selfPath != "" && strings.EqualFold(p, filepath.Clean(selfPath)) {
			return errors.New("Dockport'un kendi servisi engellenemez")
		}
		r.Target = p
	case KindIP:
		pfx, err := netip.ParsePrefix(r.Target)
		if err != nil {
			a, err2 := netip.ParseAddr(r.Target)
			if err2 != nil {
				return fmt.Errorf("geçersiz IP veya CIDR: %s", r.Target)
			}
			pfx = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		pfx = pfx.Masked()
		if pfx.Addr().IsLoopback() || pfx.Contains(netip.MustParseAddr("127.0.0.1")) || pfx.Contains(netip.IPv6Loopback()) {
			return errors.New("yerel döngü (127.0.0.0/8, ::1) engellenemez")
		}
		if pfx.Bits() == 0 {
			return errors.New("tüm adresleri engelleyen kural kabul edilmez; uygulama kuralı kullanın")
		}
		r.Target = pfx.String()
	case KindDomain:
		d := strings.TrimSuffix(strings.ToLower(r.Target), ".")
		d = strings.TrimPrefix(d, "*.")
		if !domainRe.MatchString(d) {
			return fmt.Errorf("geçersiz domain: %s", r.Target)
		}
		r.Target = d
	default:
		return fmt.Errorf("geçersiz kural türü %q (app|ip|domain)", r.Kind)
	}
	return nil
}

type store struct{ db *sql.DB }

func newStore(db *sql.DB) (*store, error) {
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	return &store{db: db}, nil
}

func (s *store) list() ([]*Rule, error) {
	rows, err := s.db.Query(`SELECT id, kind, target, action, direction, enabled, note, created, updated FROM fw_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Rule
	for rows.Next() {
		var r Rule
		var c, u int64
		if err := rows.Scan(&r.ID, &r.Kind, &r.Target, &r.Action, &r.Direction, &r.Enabled, &r.Note, &c, &u); err != nil {
			return nil, err
		}
		r.Created, r.Updated = time.UnixMilli(c), time.UnixMilli(u)
		out = append(out, &r)
	}
	return out, rows.Err()
}

// put inserts or replaces a rule (ID 0 = new).
func (s *store) put(tx *sql.Tx, r *Rule) error {
	if r.ID == 0 {
		res, err := tx.Exec(`INSERT INTO fw_rules (kind, target, action, direction, enabled, note, created, updated) VALUES (?,?,?,?,?,?,?,?)`,
			r.Kind, r.Target, r.Action, r.Direction, r.Enabled, r.Note, r.Created.UnixMilli(), r.Updated.UnixMilli())
		if err != nil {
			return err
		}
		r.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := tx.Exec(`INSERT OR REPLACE INTO fw_rules (id, kind, target, action, direction, enabled, note, created, updated) VALUES (?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Kind, r.Target, r.Action, r.Direction, r.Enabled, r.Note, r.Created.UnixMilli(), r.Updated.UnixMilli())
	return err
}

func (s *store) del(tx *sql.Tx, id int64) error {
	_, err := tx.Exec(`DELETE FROM fw_rules WHERE id = ?`, id)
	return err
}

func (s *store) journal(tx *sql.Tx, op string, ruleID int64, before, after any, summary string) error {
	b, _ := json.Marshal(before)
	a, _ := json.Marshal(after)
	_, err := tx.Exec(`INSERT INTO fw_changes (time, op, rule_id, before, after, summary) VALUES (?,?,?,?,?,?)`,
		time.Now().UnixMilli(), op, ruleID, string(b), string(a), summary)
	return err
}

func (s *store) changes(limit int) ([]*Change, error) {
	rows, err := s.db.Query(`SELECT id, time, op, COALESCE(rule_id,0), summary, undone FROM fw_changes ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Change{}
	for rows.Next() {
		var c Change
		var t int64
		if err := rows.Scan(&c.ID, &t, &c.Op, &c.RuleID, &c.Summary, &c.Undone); err != nil {
			return nil, err
		}
		c.Time = time.UnixMilli(t)
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (s *store) setting(key, def string) string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM fw_settings WHERE key = ?`, key).Scan(&v); err != nil {
		return def
	}
	return v
}

func (s *store) setSetting(tx *sql.Tx, key, value string) error {
	_, err := tx.Exec(`INSERT OR REPLACE INTO fw_settings (key, value) VALUES (?,?)`, key, value)
	return err
}

// protectedApp: shared Windows service hosts and core system processes. A rule
// on these would cut DNS, Windows Update and networking for the whole system.
func protectedApp(p string) bool {
	win := os.Getenv("SystemRoot")
	if win == "" {
		win = `C:\Windows`
	}
	for _, n := range []string{"svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe", "winlogon.exe", "spoolsv.exe"} {
		for _, d := range []string{"System32", "SysWOW64"} {
			if strings.EqualFold(p, filepath.Join(win, d, n)) {
				return true
			}
		}
	}
	return false
}
