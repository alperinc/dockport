package lanscan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

// Known is a device with what Dockport remembers about it.
type Known struct {
	Device
	Key       string    `json:"key"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	New       bool      `json:"new,omitempty"`  // not seen in earlier scans of this network
	Online    bool      `json:"online"`         // answered in the last scan
	Name      string    `json:"name,omitempty"` // given by the user
	UserType  string    `json:"userType,omitempty"`
	Trusted   bool      `json:"trusted,omitempty"` // approved by the user
	Missed    int       `json:"missed,omitempty"`  // background checks without an answer
}

// trusted: the router and this computer need no approval.
func (k *Known) trusted() bool { return k.Trusted || k.Self || k.Gateway }

// fresh drops the "new" mark once the device is approved or a day old.
func (k *Known) fresh(now time.Time) {
	k.New = k.New && !k.trusted() && now.Sub(k.FirstSeen) < 24*time.Hour
}

type netRecord struct {
	CIDR     string    `json:"cidr"`
	LastScan time.Time `json:"lastScan"`
	Seconds  int       `json:"seconds"`
	Ports    bool      `json:"ports"`
	Scans    int       `json:"scans"`
	Devices  []Known   `json:"devices"`
	Events   []Event   `json:"events,omitempty"`
}

// State is what the UI shows.
type State struct {
	Networks []Network  `json:"networks"`
	Network  string     `json:"network"` // id of the network shown
	Scanning bool       `json:"scanning"`
	Percent  int        `json:"percent"`
	Phase    string     `json:"phase,omitempty"`
	Partial  []Device   `json:"partial,omitempty"`
	Error    string     `json:"error,omitempty"`
	Last     *netRecord `json:"last,omitempty"`

	Watch     bool      `json:"watch"`
	LastCheck time.Time `json:"lastCheck"`
	EverySec  int       `json:"everySec"`
	Muted     bool      `json:"muted"` // Windows notifications are switched off for this user
}

// Session runs scans one at a time and keeps the known devices per network in
// a JSON file in the user's profile. Safe for concurrent use.
type Session struct {
	mu       sync.Mutex
	st       store
	networks []Network
	netsAt   time.Time
	shown    string
	cancel   context.CancelFunc
	pct      int
	phase    string
	partial  []Device
	err      string
}

// maxKnown bounds the remembered devices per network.
const maxKnown = 2000

// NewSession opens the remembered devices; file may be empty (nothing is kept).
func NewSession(file string) *Session {
	s := &Session{st: store{file: file}}
	s.st.load()
	return s
}

// Refresh re-reads the attached networks. It may block for a few seconds (ARP),
// so the UI calls it in the background.
func (s *Session) Refresh() {
	n, err := Networks()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.networks = n
	}
	s.netsAt = time.Now()
}

// networkID identifies a network by its router, so that the same address range
// at another place is not mixed up with this one.
func networkID(nets []Network, cidr string) string {
	p, err := ParseRange(cidr)
	if err != nil {
		return cidr
	}
	for _, n := range nets {
		if q, err := ParseRange(n.CIDR); err == nil && q.Overlaps(p) {
			if n.GatewayMAC != "" {
				return p.String() + "@" + n.GatewayMAC
			}
			return p.String() + "@" + n.Name
		}
	}
	return p.String()
}

func deviceKey(d *Device) string {
	if d.MAC != "" {
		return d.MAC
	}
	return "ip:" + d.IP
}

// Start begins a scan in the background.
func (s *Session) Start(cidr string, ports bool) error {
	if _, err := ParseRange(cidr); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return errors.New("tarama zaten sürüyor")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	s.cancel, s.pct, s.phase, s.partial, s.err = cancel, 0, "Başlıyor", nil, ""
	go s.run(ctx, cidr, ports)
	return nil
}

func (s *Session) run(ctx context.Context, cidr string, ports bool) {
	began := time.Now()
	s.Refresh()
	res, err := Scan(ctx, cidr, Options{Ports: ports, Progress: func(p int, phase string, ds []Device) {
		s.mu.Lock()
		if p >= s.pct {
			s.pct, s.phase = p, phase
			if ds != nil {
				s.partial = ds
			}
		}
		s.mu.Unlock()
	}})
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancel()
	s.cancel, s.partial = nil, nil
	switch {
	case errors.Is(err, context.Canceled):
		s.err = "Tarama durduruldu; önceki sonuç korunuyor."
	case errors.Is(err, context.DeadlineExceeded):
		s.err = "Tarama 10 dakikada bitmedi; daha dar bir aralık seçin."
	case err != nil:
		s.err = "Tarama yapılamadı: " + err.Error()
	default:
		id := networkID(s.networks, cidr)
		secs := int(time.Since(began).Seconds() + 0.5)
		err := s.st.change(func(db *database) error {
			db.Nets[id] = merge(db.Nets[id], res, began, ports)
			db.Nets[id].Seconds = secs
			return nil
		})
		s.shown = id
		if err != nil {
			s.err = "Sonuç kaydedilemedi: " + err.Error()
		}
	}
}

// merge combines a finished scan with what was known. Devices that did not
// answer stay in the list as offline.
func merge(old *netRecord, res *Result, at time.Time, ports bool) *netRecord {
	r := &netRecord{CIDR: res.CIDR, LastScan: at, Ports: ports, Scans: 1}
	prev := map[string]Known{}
	if old != nil {
		r.Scans, r.Events = old.Scans+1, old.Events
		for _, k := range old.Devices {
			prev[k.Key] = k
		}
	}
	for _, d := range res.Devices {
		k := Known{Device: d, Key: deviceKey(&d), FirstSeen: at, LastSeen: at, Online: true}
		if p, ok := prev[k.Key]; ok {
			k.FirstSeen, k.Name, k.UserType, k.Trusted, k.New = p.FirstSeen, p.Name, p.UserType, p.Trusted, p.New
			k.fresh(at)
			if !p.Online {
				r.event(at, "join", &k)
			}
			if k.Hostname == "" {
				k.Hostname = p.Hostname
			}
			if !ports { // a quick scan knows nothing about ports: keep the earlier findings
				k.Ports, k.HTTPServer, k.HTTPTitle, k.TLSName, k.SSH, k.SNMP = p.Ports, p.HTTPServer, p.HTTPTitle, p.TLSName, p.SSH, p.SNMP
				k.Type = classify(&k.Device)
			}
			if p.Type == "ios" && (k.Type == "phone" || k.Type == "apple" || k.Type == "") {
				k.Type = "ios" // a sleeping iPhone closes its port; the same MAC is still the same device
			}
			delete(prev, k.Key)
		} else {
			if k.New = old != nil && !k.trusted(); k.New {
				r.event(at, "new", &k)
			}
		}
		r.Devices = append(r.Devices, k)
	}
	for _, k := range old.known() {
		if _, gone := prev[k.Key]; gone && len(r.Devices) < maxKnown {
			if k.Online {
				r.event(k.LastSeen, "leave", &k)
			}
			k.Online = false
			k.fresh(at)
			r.Devices = append(r.Devices, k)
		}
	}
	return r
}

func (r *netRecord) known() []Known {
	if r == nil {
		return nil
	}
	return r.Devices
}

// Cancel stops a running scan.
func (s *Session) Cancel() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}

// State returns a copy for the UI and never blocks on the network.
func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.load()
	nets := s.st.db.Nets
	if time.Since(s.netsAt) > time.Minute {
		s.netsAt = time.Now()
		go s.Refresh()
	}
	st := State{Networks: s.networks, Scanning: s.cancel != nil, Percent: s.pct, Phase: s.phase, Partial: s.partial, Error: s.err,
		Watch: s.st.db.Watch, LastCheck: s.st.db.LastCheck, EverySec: int(WatchEvery / time.Second), Muted: toastsOff()}
	// Show the network that was just scanned, else the one we are attached to now.
	// Devices remembered from another place are not shown as if they were here.
	id := s.shown
	if id == "" || nets[id] == nil || !attached(s.networks, id) {
		id = ""
		for _, n := range s.networks {
			if x := networkID(s.networks, n.CIDR); nets[x] != nil {
				id = x
				break
			}
		}
	}
	if r := nets[id]; r != nil {
		c := *r
		c.Devices = append([]Known(nil), r.Devices...)
		c.Events = append([]Event(nil), r.Events...)
		st.Last, st.Network = &c, id
	}
	return st
}

func attached(nets []Network, id string) bool {
	cidr, _, _ := strings.Cut(id, "@")
	return networkID(nets, cidr) == id
}

// Types a user may choose; the same keys classify returns.
var types = map[string]bool{"": true, "computer": true, "server": true, "phone": true, "ios": true, "apple": true, "router": true, "network": true, "printer": true,
	"camera": true, "nas": true, "tv": true, "speaker": true, "iot": true, "voip": true, "console": true}

// Edit stores the user's name and type for a device ("" removes them).
func (s *Session) Edit(key, name, typ string) error {
	if !types[typ] {
		return errors.New("bilinmeyen cihaz türü")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.change(func(db *database) error {
		return db.each([]string{key}, func(k *Known) { k.Name, k.UserType = clean(name, 60), typ })
	})
}

// each applies fn to the devices with these keys, in all networks.
func (db *database) each(keys []string, fn func(*Known)) error {
	found := false
	for _, r := range db.Nets {
		for i := range r.Devices {
			if slices.Contains(keys, r.Devices[i].Key) {
				fn(&r.Devices[i])
				found = true
			}
		}
	}
	if !found {
		return errors.New("cihaz bulunamadı")
	}
	return nil
}

// Trust marks devices as known to the user, or takes that back.
func (s *Session) Trust(keys []string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.change(func(db *database) error {
		return db.each(keys, func(k *Known) { k.Trusted = on; k.New = k.New && !on })
	})
}

// toastsOff reads the user's "Get notifications from apps" switch.
func toastsOff() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\PushNotifications`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("ToastEnabled")
	return err == nil && v == 0
}

// Watching reports whether the background check is on.
func (s *Session) Watching() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.load()
	return s.st.db.Watch
}

// SetWatch switches the background check on or off.
func (s *Session) SetWatch(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.change(func(db *database) error { db.Watch = on; return nil })
}

// Forget deletes everything remembered about devices.
func (s *Session) Forget() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return errors.New("tarama sürüyor")
	}
	s.shown, s.err = "", ""
	return s.st.change(func(db *database) error { db.Nets = map[string]*netRecord{}; return nil })
}

// Has reports whether ip belongs to a device of the shown network, and its open ports.
func (s *Session) Has(ip string) (*Known, bool) {
	if st := s.State(); st.Last != nil {
		for i := range st.Last.Devices {
			if st.Last.Devices[i].IP == ip {
				return &st.Last.Devices[i], true
			}
		}
	}
	return nil, false
}
