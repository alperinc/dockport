//go:build windows

package firewall

// Ask mode ("Sor modu"), driverless.
//
// When on, a low-weight block filter in Dockport's dynamic WFP sublayer stops
// new outbound internet connections of every program that has no rule. Local
// networks and loopback stay open, as do Windows service hosts, Dockport
// itself and every app with an "allow" rule. WFP reports each blocked attempt
// as a classify-drop net event; Dockport turns the ones caused by its own
// filter into prompts ("X wants to reach Y: allow / block").
//
// Unlike a kernel callout, user-mode WFP cannot hold a connection while the
// user decides: the first attempt fails and the program's retry succeeds once
// it is allowed. Like every Dockport filter, the ask filters live in the
// dynamic session and disappear when the service stops.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"dockport/internal/log"
	"dockport/internal/wfp"

	"golang.org/x/sys/windows"
)

const (
	weightAskBlock = 1 // default block of ask mode: everything else beats it
	weightAskLocal = 4 // loopback / LAN stay open in ask mode
	weightAllow    = 6 // allow rules and system hosts; app/IP block rules (10, 14) still win
	maxPrompts     = 200
)

// Prompt is a program that ask mode stopped and that has no rule yet.
type Prompt struct {
	Path     string    `json:"path"`
	Name     string    `json:"name"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Count    int       `json:"count"`
	Remote   string    `json:"remote"`
	Protocol string    `json:"protocol"`
}

// AskStatus is the ask-mode state for the API.
type AskStatus struct {
	Enabled     bool      `json:"enabled"`
	Active      bool      `json:"active"` // filters installed (needs the firewall on)
	AutoWindows bool      `json:"autoWindows"`
	Collecting  bool      `json:"collecting"` // Windows records WFP drop events
	Error       string    `json:"error,omitempty"`
	KernelDrops int       `json:"kernelDrops"` // blocked attempts without a program (kernel sockets)
	Prompts     []*Prompt `json:"prompts"`
}

type askState struct {
	filters []uint64
	ownMu   sync.RWMutex
	owners  map[uint64]int64 // Dockport block filter -> rule id (askOwner for ask mode)
	stop    func()           // drop-event subscription (while the engine is open)
	err     string
	collect bool
	prompts map[string]*Prompt // key: lower-case path
	kernel  int
	devices map[string]string
	dropCh  chan ownedDrop
	blocked []*Blocked // ring, oldest first
}

type ownedDrop struct {
	wfp.Drop
	owner int64
}

const askOwner = -1

func newAskState() *askState {
	return &askState{owners: map[uint64]int64{}, prompts: map[string]*Prompt{}, dropCh: make(chan ownedDrop, 512)}
}

// systemHosts: programs that always pass ask mode (shared service hosts and
// core processes; same list that may not get rules).
var (
	hostsOnce sync.Once
	hostsList []string
)

func systemHosts() []string {
	hostsOnce.Do(func() { hostsList = findSystemHosts() })
	return hostsList
}

func findSystemHosts() []string {
	win := os.Getenv("SystemRoot")
	if win == "" {
		win = `C:\Windows`
	}
	var out []string
	for _, n := range []string{"svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "spoolsv.exe"} {
		for _, d := range []string{"System32", "SysWOW64"} {
			p := filepath.Join(win, d, n)
			if _, err := os.Stat(p); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// windowsComponent: shipped with Windows or Microsoft Defender. With
// "autoWindows" on these get an allow rule automatically instead of a prompt.
func windowsComponent(p string) bool {
	lp := strings.ToLower(p)
	roots := []string{os.Getenv("SystemRoot"),
		filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender"),
		filepath.Join(os.Getenv("ProgramData"), "Microsoft", "Windows Defender")}
	for _, r := range roots {
		if r != "" && strings.HasPrefix(lp, strings.ToLower(r)+`\`) {
			return true
		}
	}
	return false
}

// applyAskLocked installs the ask-mode filters and the drop subscription.
func (m *Manager) applyAskLocked() {
	a := m.askSt
	if m.eng == nil || !m.ask || len(a.filters) > 0 {
		return
	}
	a.err = ""
	a.collect, _ = m.eng.CollectingNetEvents()
	if err := m.eng.Begin(); err != nil {
		a.err = err.Error()
		return
	}
	var block []uint64
	err := func() error {
		hosts := systemHosts()
		if m.selfPath != "" {
			hosts = append(hosts, m.selfPath)
		}
		for _, h := range hosts {
			id, err := wfp.AppID(h)
			if err != nil {
				continue
			}
			for _, l := range []windows.GUID{wfp.LayerALEAuthConnectV4, wfp.LayerALEAuthConnectV6} {
				fid, err := m.eng.Add(wfp.Spec{Name: "Dockport sor modu: sistem " + filepath.Base(h), Layer: l, Permit: true, Weight: weightAllow, AppID: id})
				if err != nil {
					return err
				}
				a.filters = append(a.filters, fid)
			}
		}
		for _, p := range lanPrefixes {
			l := wfp.LayerALEAuthConnectV4
			if p.Addr().Is6() {
				l = wfp.LayerALEAuthConnectV6
			}
			pp := p
			fid, err := m.eng.Add(wfp.Spec{Name: "Dockport sor modu: yerel ağ " + p.String(), Layer: l, Permit: true, Weight: weightAskLocal, Remote: &pp})
			if err != nil {
				return err
			}
			a.filters = append(a.filters, fid)
		}
		for _, l := range []windows.GUID{wfp.LayerALEAuthConnectV4, wfp.LayerALEAuthConnectV6} {
			fid, err := m.eng.Add(wfp.Spec{Name: "Dockport sor modu: kuralı olmayan uygulamalar", Layer: l, Weight: weightAskBlock})
			if err != nil {
				return err
			}
			a.filters = append(a.filters, fid)
			block = append(block, fid)
		}
		return nil
	}()
	if err == nil {
		err = m.eng.Commit()
	} else {
		m.eng.Abort()
	}
	if err != nil {
		a.filters, a.err = nil, err.Error()
		log.Warningf("firewall: sor modu uygulanamadı: %s", err)
		return
	}
	m.setOwners(block, askOwner)
	log.Infof("firewall: sor modu etkin (%d filtre)", len(a.filters))
}

// removeAskLocked removes the ask filters (the engine may stay open).
func (m *Manager) removeAskLocked() {
	a := m.askSt
	if m.eng != nil {
		for _, id := range a.filters {
			_ = m.eng.Delete(id)
		}
	}
	m.dropOwners(a.filters)
	a.filters = nil
}

// onDrop runs on a WFP thread: keep it short and never block.
func (m *Manager) onDrop(d wfp.Drop) {
	a := m.askSt
	a.ownMu.RLock()
	owner, ours := a.owners[d.FilterID]
	a.ownMu.RUnlock()
	if !ours {
		return // another product's filter (Windows Firewall, Portmaster, ...)
	}
	select {
	case a.dropCh <- ownedDrop{d, owner}:
	default:
	}
}

// canonicalPath returns the on-disk spelling of an existing file.
func canonicalPath(p string) string {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	h, err := windows.CreateFile(u, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return p
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) > len(buf) {
		return p
	}
	s := windows.UTF16ToString(buf[:n])
	s = strings.TrimPrefix(s, `\\?\`)
	if strings.HasPrefix(s, `UNC\`) {
		return p
	}
	return s
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1, 58:
		return "icmp"
	}
	return fmt.Sprint(p)
}

// handleDrop (worker goroutine) records a blocked attempt and, for ask mode,
// turns it into a prompt or an automatic rule.
func (m *Manager) handleDrop(od ownedDrop) {
	a := m.askSt
	d := od.Drop
	p := m.dropPath(d)
	m.recordBlocked(d, od.owner, p)
	if od.owner != askOwner {
		return
	}
	if d.AppID == "" {
		m.mu.Lock()
		a.kernel++
		m.mu.Unlock()
		return
	}
	if p == "" {
		return
	}
	m.mu.Lock()
	auto := m.askAuto
	m.mu.Unlock()
	key := strings.ToLower(p)

	if auto && windowsComponent(p) {
		if _, err := m.Create(Rule{Kind: KindApp, Target: p, Action: ActionAllow, Direction: DirOut, Enabled: true,
			Note: "Otomatik: Windows bileşeni (sor modu)"}); err == nil {
			log.Infof("firewall: sor modu, Windows bileşenine otomatik izin: %s", p)
			return
		}
	}

	m.mu.Lock()
	for _, r := range m.rules {
		if r.Kind == KindApp && strings.EqualFold(r.Target, p) {
			m.mu.Unlock()
			return // a rule was added meanwhile
		}
	}
	pr := a.prompts[key]
	isNew := pr == nil
	if isNew {
		if len(a.prompts) >= maxPrompts {
			m.mu.Unlock()
			return
		}
		pr = &Prompt{Path: p, Name: filepath.Base(p), First: d.Time}
		a.prompts[key] = pr
	}
	pr.Last, pr.Count = d.Time, pr.Count+1
	if d.Remote.IsValid() {
		pr.Remote = d.Remote.String()
	}
	pr.Protocol = protoName(d.Protocol)
	c := *pr
	cb := m.OnPrompt
	m.mu.Unlock()
	if isNew {
		log.Infof("firewall: sor modu, yeni istek: %s -> %s", p, c.Remote)
		if cb != nil {
			cb(&c)
		}
	}
}

// AskStatus returns the ask-mode state and pending prompts (newest first).
func (m *Manager) AskStatus() *AskStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.askSt
	s := &AskStatus{Enabled: m.ask, Active: len(a.filters) > 0, AutoWindows: m.askAuto, Collecting: a.collect,
		Error: a.err, KernelDrops: a.kernel, Prompts: []*Prompt{}}
	for _, p := range a.prompts {
		c := *p
		s.Prompts = append(s.Prompts, &c)
	}
	sort.Slice(s.Prompts, func(i, j int) bool { return s.Prompts[i].Last.After(s.Prompts[j].Last) })
	return s
}

// DismissPrompt forgets a prompt without creating a rule (the app stays blocked).
func (m *Manager) DismissPrompt(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.askSt.prompts, strings.ToLower(path))
}

type askChange struct {
	On     bool    `json:"on"`
	Seeded []int64 `json:"seeded,omitempty"`
}

// SetAsk turns ask mode on or off. When turning it on, seed lists programs
// (typically those online right now) that receive allow rules in the same
// step, so they keep working; undoing the change removes those rules again.
func (m *Manager) SetAsk(on bool, seed []string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if on == m.ask {
		return 0, nil
	}
	var seeded []*Rule
	if on {
		now := time.Now()
		seen := map[string]bool{}
		for _, p := range seed {
			r := Rule{Kind: KindApp, Target: p, Action: ActionAllow, Direction: DirOut, Enabled: true, Note: "Sor modu açılırken çevrimiçiydi", Created: now, Updated: now}
			if Normalize(&r, m.selfPath) != nil || seen[strings.ToLower(r.Target)] || m.duplicateLocked(&r) {
				continue
			}
			seen[strings.ToLower(r.Target)] = true
			seeded = append(seeded, &r)
		}
	}
	after := askChange{On: on}
	err := m.tx(func(tx *sql.Tx) error {
		for _, r := range seeded {
			if err := m.st.put(tx, r); err != nil {
				return err
			}
			after.Seeded = append(after.Seeded, r.ID)
		}
		if err := m.st.setSetting(tx, "ask", map[bool]string{true: "1", false: "0"}[on]); err != nil {
			return err
		}
		sum := "Sor modu kapatıldı"
		if on {
			sum = fmt.Sprintf("Sor modu açıldı (%d uygulamaya izin verildi)", len(seeded))
		}
		return m.st.journal(tx, "ask", 0, !on, after, sum)
	})
	if err != nil {
		for _, r := range seeded {
			r.ID = 0
		}
		return 0, err
	}
	for _, r := range seeded {
		m.rules[r.ID] = r
		m.applyLocked(r)
	}
	m.ask = on
	if on {
		m.applyAskLocked()
	} else {
		m.removeAskLocked()
		m.askSt.prompts = map[string]*Prompt{}
	}
	return len(seeded), nil
}

// SetAskAuto sets whether Windows components get automatic allow rules.
func (m *Manager) SetAskAuto(on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if on == m.askAuto {
		return nil
	}
	err := m.tx(func(tx *sql.Tx) error {
		if err := m.st.setSetting(tx, "askAuto", map[bool]string{true: "1", false: "0"}[on]); err != nil {
			return err
		}
		return m.st.journal(tx, "askauto", 0, !on, on, map[bool]string{true: "Windows bileşenlerine otomatik izin açıldı", false: "Windows bileşenlerine otomatik izin kapatıldı"}[on])
	})
	if err == nil {
		m.askAuto = on
	}
	return err
}

// undoAsk restores ask mode from a journal entry (inside Undo's transaction).
func (m *Manager) undoAsk(tx *sql.Tx, before, after string) (func(), error) {
	var was bool
	var ch askChange
	if err := json.Unmarshal([]byte(before), &was); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(after), &ch)
	for _, id := range ch.Seeded {
		if err := m.st.del(tx, id); err != nil {
			return nil, err
		}
	}
	if err := m.st.setSetting(tx, "ask", map[bool]string{true: "1", false: "0"}[was]); err != nil {
		return nil, err
	}
	return func() {
		for _, id := range ch.Seeded {
			m.removeLocked(id)
			delete(m.rules, id)
		}
		m.ask = was
		if was {
			m.applyAskLocked()
		} else {
			m.removeAskLocked()
			m.askSt.prompts = map[string]*Prompt{}
		}
	}, nil
}

func (m *Manager) undoAskAuto(tx *sql.Tx, before string) (func(), error) {
	var was bool
	if err := json.Unmarshal([]byte(before), &was); err != nil {
		return nil, err
	}
	if err := m.st.setSetting(tx, "askAuto", map[bool]string{true: "1", false: "0"}[was]); err != nil {
		return nil, err
	}
	return func() { m.askAuto = was }, nil
}
