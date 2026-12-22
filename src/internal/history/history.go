// Package history stores connections and DNS queries locally in SQLite
// (pure-Go driver, no cgo), similar to Portmaster's netquery history.db.
package history

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"dockport/internal/monitor"
	"dockport/internal/tracker"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS connections (
	id          INTEGER PRIMARY KEY,
	started     INTEGER NOT NULL, -- unix ms
	ended       INTEGER,
	last_seen   INTEGER NOT NULL,
	pid         INTEGER NOT NULL,
	app_name    TEXT NOT NULL,
	app_path    TEXT NOT NULL,
	protocol    TEXT NOT NULL,
	direction   TEXT NOT NULL,
	local_ip    TEXT NOT NULL,
	local_port  INTEGER NOT NULL,
	remote_ip   TEXT NOT NULL,
	remote_port INTEGER NOT NULL,
	domain      TEXT NOT NULL DEFAULT '',
	bytes_sent  INTEGER NOT NULL DEFAULT 0,
	bytes_recv  INTEGER NOT NULL DEFAULT 0,
	source      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS conn_started ON connections(started);
CREATE INDEX IF NOT EXISTS conn_app ON connections(app_path);
CREATE INDEX IF NOT EXISTS conn_domain ON connections(domain);
CREATE INDEX IF NOT EXISTS conn_remote ON connections(remote_ip);

CREATE TABLE IF NOT EXISTS dns (
	id       INTEGER PRIMARY KEY,
	time     INTEGER NOT NULL,
	pid      INTEGER NOT NULL,
	app_name TEXT NOT NULL,
	app_path TEXT NOT NULL,
	domain   TEXT NOT NULL,
	qtype    INTEGER NOT NULL,
	status   INTEGER NOT NULL,
	ips      TEXT NOT NULL, -- JSON array
	cnames   TEXT NOT NULL  -- JSON array
);
CREATE INDEX IF NOT EXISTS dns_time ON dns(time);
CREATE INDEX IF NOT EXISTS dns_domain ON dns(domain);
`

// DB is the history database.
type DB struct {
	db *sql.DB
}

// Open opens (and creates) the database file.
func Open(path string) (*DB, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // single writer; reads are short
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("history schema: %w", err)
	}
	// v0.7: service name of svchost connections.
	if !hasColumn(db, "connections", "app_service") {
		if _, err := db.Exec(`ALTER TABLE connections ADD COLUMN app_service TEXT NOT NULL DEFAULT ''`); err != nil {
			db.Close()
			return nil, fmt.Errorf("history migrate: %w", err)
		}
	}
	return &DB{db: db}, nil
}

// Close closes the database.
func (h *DB) Close() error { return h.db.Close() }

// SQL exposes the shared connection for other local stores (firewall rules).
func (h *DB) SQL() *sql.DB { return h.db }

func ms(t time.Time) int64 { return t.UnixMilli() }

// SaveFlows implements tracker.Sink.
func (h *DB) SaveFlows(flows []*tracker.Flow) error {
	if len(flows) == 0 {
		return nil
	}
	tx, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.Prepare(`INSERT INTO connections (started, ended, last_seen, pid, app_name, app_path, protocol, direction,
		local_ip, local_port, remote_ip, remote_port, domain, bytes_sent, bytes_recv, source, app_service)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	upd, err := tx.Prepare(`UPDATE connections SET ended=?, last_seen=?, direction=?, domain=?, bytes_sent=?, bytes_recv=? WHERE id=?`)
	if err != nil {
		return err
	}
	defer upd.Close()
	for _, f := range flows {
		var ended any
		if f.Ended != nil {
			ended = ms(*f.Ended)
		}
		if f.ID == 0 {
			res, err := ins.Exec(ms(f.Started), ended, ms(f.LastSeen), f.Process.PID, f.Process.Name, f.Process.Path,
				f.Protocol, string(f.Direction), f.Local.Addr().String(), f.Local.Port(), f.Remote.Addr().String(), f.Remote.Port(),
				f.Domain, f.BytesSent, f.BytesRecv, f.Source, f.Process.Service)
			if err != nil {
				return err
			}
			f.ID, _ = res.LastInsertId()
		} else if _, err := upd.Exec(ended, ms(f.LastSeen), string(f.Direction), f.Domain, f.BytesSent, f.BytesRecv, f.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveDNS implements tracker.Sink.
func (h *DB) SaveDNS(recs []*tracker.DNSRecord) error {
	if len(recs) == 0 {
		return nil
	}
	tx, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.Prepare(`INSERT INTO dns (time, pid, app_name, app_path, domain, qtype, status, ips, cnames) VALUES (?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, r := range recs {
		ips, _ := json.Marshal(r.IPs)
		cn, _ := json.Marshal(r.CNAMEs)
		if _, err := ins.Exec(ms(r.Time), r.Process.PID, r.Process.Name, r.Process.Path, r.Domain, r.QType, r.Status, string(ips), string(cn)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MarkOpenAsEnded closes rows left open by an unclean shutdown.
func (h *DB) MarkOpenAsEnded() error {
	_, err := h.db.Exec(`UPDATE connections SET ended = last_seen WHERE ended IS NULL`)
	return err
}

// Prune deletes records older than the retention period.
func (h *DB) Prune(retention time.Duration) (int64, error) {
	cut := ms(time.Now().Add(-retention))
	r1, err := h.db.Exec(`DELETE FROM connections WHERE started < ? AND ended IS NOT NULL`, cut)
	if err != nil {
		return 0, err
	}
	r2, err := h.db.Exec(`DELETE FROM dns WHERE time < ?`, cut)
	if err != nil {
		return 0, err
	}
	a, _ := r1.RowsAffected()
	b, _ := r2.RowsAffected()
	return a + b, nil
}

// Query filters history searches.
type Query struct {
	Text      string // matches app name/path, domain, remote IP
	Since     time.Time
	Until     time.Time
	Protocol  string
	Direction string
	Limit     int
}

func (q *Query) where(textCols []string, timeCol string) (string, []any) {
	var conds []string
	var args []any
	if q.Text != "" {
		var ors []string
		for _, c := range textCols {
			ors = append(ors, c+" LIKE ? ESCAPE '\\'")
			args = append(args, "%"+escapeLike(strings.ToLower(q.Text))+"%")
		}
		conds = append(conds, "("+strings.Join(ors, " OR ")+")")
	}
	if !q.Since.IsZero() {
		conds = append(conds, timeCol+" >= ?")
		args = append(args, ms(q.Since))
	}
	if !q.Until.IsZero() {
		conds = append(conds, timeCol+" <= ?")
		args = append(args, ms(q.Until))
	}
	if q.Protocol != "" && timeCol == "started" {
		conds = append(conds, "protocol = ?")
		args = append(args, q.Protocol)
	}
	if q.Direction != "" && timeCol == "started" {
		conds = append(conds, "direction = ?")
		args = append(args, q.Direction)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func limit(n int) int {
	if n <= 0 || n > 10000 {
		return 500
	}
	return n
}

// SearchConnections returns matching connections, newest first.
func (h *DB) SearchConnections(q Query) ([]*tracker.Flow, error) {
	w, args := q.where([]string{"lower(app_name)", "lower(app_path)", "lower(app_service)", "domain", "remote_ip"}, "started")
	rows, err := h.db.Query(`SELECT id, started, ended, last_seen, pid, app_name, app_path, protocol, direction, local_ip, local_port,
		remote_ip, remote_port, domain, bytes_sent, bytes_recv, source, app_service FROM connections`+w+` ORDER BY started DESC LIMIT ?`, append(args, limit(q.Limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*tracker.Flow{}
	for rows.Next() {
		var f tracker.Flow
		var started, lastSeen int64
		var ended sql.NullInt64
		var dir, lip, rip string
		var lport, rport uint16
		if err := rows.Scan(&f.ID, &started, &ended, &lastSeen, &f.Process.PID, &f.Process.Name, &f.Process.Path, &f.Protocol, &dir,
			&lip, &lport, &rip, &rport, &f.Domain, &f.BytesSent, &f.BytesRecv, &f.Source, &f.Process.Service); err != nil {
			return nil, err
		}
		f.Started, f.LastSeen = time.UnixMilli(started), time.UnixMilli(lastSeen)
		if ended.Valid {
			e := time.UnixMilli(ended.Int64)
			f.Ended = &e
		}
		f.Direction = monitor.Direction(dir)
		f.Process.Access = f.Process.Path != ""
		la, _ := netip.ParseAddr(lip)
		ra, _ := netip.ParseAddr(rip)
		f.Local, f.Remote = netip.AddrPortFrom(la, lport), netip.AddrPortFrom(ra, rport)
		out = append(out, &f)
	}
	return out, rows.Err()
}

// SearchDNS returns matching DNS records, newest first.
func (h *DB) SearchDNS(q Query) ([]*tracker.DNSRecord, error) {
	w, args := q.where([]string{"lower(app_name)", "lower(app_path)", "domain", "ips"}, "time")
	rows, err := h.db.Query(`SELECT id, time, pid, app_name, app_path, domain, qtype, status, ips, cnames FROM dns`+w+
		` ORDER BY time DESC LIMIT ?`, append(args, limit(q.Limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*tracker.DNSRecord{}
	for rows.Next() {
		var r tracker.DNSRecord
		var t int64
		var ips, cn string
		if err := rows.Scan(&r.ID, &t, &r.Process.PID, &r.Process.Name, &r.Process.Path, &r.Domain, &r.QType, &r.Status, &ips, &cn); err != nil {
			return nil, err
		}
		r.Time = time.UnixMilli(t)
		r.Process.Access = r.Process.Path != ""
		_ = json.Unmarshal([]byte(ips), &r.IPs)
		_ = json.Unmarshal([]byte(cn), &r.CNAMEs)
		out = append(out, &r)
	}
	return out, rows.Err()
}

// AppUsage is per-application traffic over a period.
type AppUsage struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Service     string `json:"service,omitempty"`
	Connections int64  `json:"connections"`
	BytesSent   int64  `json:"bytesSent"`
	BytesRecv   int64  `json:"bytesRecv"`
}

// Usage aggregates traffic per application for connections active since t.
func (h *DB) Usage(since time.Time) ([]*AppUsage, error) {
	rows, err := h.db.Query(`SELECT app_name, app_path, app_service, COUNT(*), SUM(bytes_sent), SUM(bytes_recv) FROM connections
		WHERE last_seen >= ? AND remote_ip NOT IN ('127.0.0.1', '::1') GROUP BY app_path, app_service, app_name ORDER BY SUM(bytes_sent)+SUM(bytes_recv) DESC`, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AppUsage{}
	for rows.Next() {
		var u AppUsage
		if err := rows.Scan(&u.Name, &u.Path, &u.Service, &u.Connections, &u.BytesSent, &u.BytesRecv); err != nil {
			return nil, err
		}
		out = append(out, &u)
	}
	return out, rows.Err()
}

func hasColumn(db *sql.DB, table, col string) bool {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil && n == col {
			return true
		}
	}
	return false
}
