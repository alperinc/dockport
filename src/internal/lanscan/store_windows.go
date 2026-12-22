package lanscan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// Event is something that happened to a device on a network.
type Event struct {
	At   time.Time `json:"at"`
	Key  string    `json:"key"`
	Kind string    `json:"kind"` // new | join | leave
	IP   string    `json:"ip"`
}

const (
	maxEvents = 400
	eventAge  = 30 * 24 * time.Hour
)

func (r *netRecord) event(at time.Time, kind string, k *Known) {
	r.Events = append(r.Events, Event{At: at, Key: k.Key, Kind: kind, IP: k.IP})
	for len(r.Events) > 0 && (len(r.Events) > maxEvents || time.Since(r.Events[0].At) > eventAge) {
		r.Events = r.Events[1:]
	}
}

// database is the content of devices.json.
type database struct {
	Version   int                   `json:"version"`
	Watch     bool                  `json:"watch"`
	LastCheck time.Time             `json:"lastCheck"`
	Nets      map[string]*netRecord `json:"nets"`
}

// store shares devices.json between the window and the tray process: every
// change re-reads the file under a lock, so neither overwrites the other.
type store struct {
	file string
	db   database
	mod  time.Time
	size int64
}

func decodeDB(b []byte) (database, error) {
	var d database
	err := json.Unmarshal(b, &d)
	if err == nil && d.Version == 0 { // up to 0.8.x the file was the network map itself
		d = database{}
		err = json.Unmarshal(b, &d.Nets)
	}
	if err != nil {
		return database{}, err
	}
	for id, r := range d.Nets {
		if r == nil {
			delete(d.Nets, id)
			continue
		}
		for i := range r.Devices { // apply the current rules to devices saved by an older version
			if k := &r.Devices[i]; k.Type == "phone" {
				k.Type = classify(&k.Device)
			}
		}
	}
	return d, nil
}

// load reads the file if it changed since the last time.
func (s *store) load() {
	if s.db.Nets == nil {
		s.db.Nets = map[string]*netRecord{}
	}
	if s.file == "" {
		return
	}
	st, err := os.Stat(s.file)
	if err != nil || (st.ModTime().Equal(s.mod) && st.Size() == s.size) {
		return
	}
	b, err := os.ReadFile(s.file)
	if err != nil {
		return
	}
	d, err := decodeDB(b)
	if err != nil {
		_ = os.Rename(s.file, s.file+".bozuk") // keep a damaged file for inspection
		return
	}
	if d.Nets == nil {
		d.Nets = map[string]*netRecord{}
	}
	s.db, s.mod, s.size = d, st.ModTime(), st.Size()
}

// change applies fn to the current file content and saves the result; nothing
// is saved if fn fails.
func (s *store) change(fn func(*database) error) error {
	if s.file != "" {
		if err := os.MkdirAll(filepath.Dir(s.file), 0o700); err != nil {
			return err
		}
		l, err := os.OpenFile(s.file+".lock", os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		defer l.Close() // releases the lock
		if err := windows.LockFileEx(windows.Handle(l.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, new(windows.Overlapped)); err != nil {
			return err
		}
	}
	s.load()
	if err := fn(&s.db); err != nil {
		s.mod = time.Time{} // re-read: fn may have changed something before it failed
		return err
	}
	if s.file == "" {
		return nil
	}
	s.db.Version = 2
	b, err := json.Marshal(&s.db)
	if err != nil {
		return err
	}
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.file); err != nil {
		return err
	}
	if st, err := os.Stat(s.file); err == nil {
		s.mod, s.size = st.ModTime(), st.Size()
	}
	return nil
}
