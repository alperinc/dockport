//go:build windows

// Package firewall turns Dockport rules into WFP filters.
//
// Enforcement uses a dynamic WFP session (see package wfp): turning the
// firewall off, stopping the service or uninstalling Dockport removes every
// filter immediately. Rules live in the local database and are re-applied on
// start. Every change is journaled and can be undone.
package firewall

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"dockport/internal/log"
	"dockport/internal/monitor"
	"dockport/internal/wfp"

	"golang.org/x/sys/windows"
)

var subLayerGUID = windows.GUID{Data1: 0x5c1f0d2e, Data2: 0x7a41, Data3: 0x4b8e, Data4: [8]byte{0x9d, 0x63, 0x2a, 0x1e, 0x44, 0x0c, 0xd7, 0x91}}

const (
	weightBlock     = 10 // app block
	weightLANPermit = 12 // loopback / LAN exceptions of app rules
	weightIPBlock   = 14 // IP and domain blocks beat app exceptions
	domainRefresh   = 10 * time.Minute
)

// Private/local destinations allowed by "lan-only" app rules.
// Loopback stays open for blocked apps: many programs (curl, Python, Node)
// build internal socket pairs over 127.0.0.1, and cutting it breaks or even
// crashes them. Loopback never leaves the machine.
var loopbackPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

var lanPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("ff00::/8"),
}

func isLAN(a netip.Addr) bool {
	for _, p := range lanPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type applied struct {
	filters   []uint64
	domainIPs map[netip.Addr][]uint64
	err       string
}

// Manager owns the WFP session and the rule set.
type Manager struct {
	mu       sync.Mutex
	st       *store
	eng      *wfp.Engine
	enabled  bool
	rules    map[int64]*Rule
	state    map[int64]*applied
	selfPath string
	procs    *monitor.ProcessResolver
	dnsCh    chan dnsEvent
	cancel   context.CancelFunc
	engErr   string
	ask      bool
	askAuto  bool
	askSt    *askState

	// OnPrompt is called (outside locks) when ask mode stops a program that
	// has no rule for the first time.
	OnPrompt func(*Prompt)
}

type dnsEvent struct {
	names []string
	ips   []netip.Addr
}

// New loads rules; call Start to enforce them.
func New(db *sql.DB, selfPath string, procs *monitor.ProcessResolver) (*Manager, error) {
	st, err := newStore(db)
	if err != nil {
		return nil, fmt.Errorf("firewall store: %w", err)
	}
	m := &Manager{st: st, rules: map[int64]*Rule{}, state: map[int64]*applied{}, selfPath: selfPath, procs: procs, dnsCh: make(chan dnsEvent, 256)}
	rules, err := st.list()
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		m.rules[r.ID] = r
	}
	m.enabled = st.setting("enabled", "1") == "1"
	m.ask = st.setting("ask", "0") == "1"
	m.askAuto = st.setting("askAuto", "1") == "1"
	m.askSt = newAskState()
	return m, nil
}

// Start opens the WFP session (if enabled) and starts background workers.
func (m *Manager) Start(ctx context.Context) {
	ctx, m.cancel = context.WithCancel(ctx)
	m.mu.Lock()
	if m.enabled {
		m.openLocked()
	}
	m.mu.Unlock()
	go m.worker(ctx)
}

// Close removes all filters (closes the dynamic session).
func (m *Manager) Close() {
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeLocked()
}

func (m *Manager) openLocked() {
	if m.eng != nil {
		return
	}
	e, err := wfp.Open("Dockport", subLayerGUID)
	if err != nil {
		m.engErr = err.Error()
		log.Errorf("firewall: %s", err)
		return
	}
	m.eng, m.engErr = e, ""
	m.subscribeLocked()
	ids := make([]int64, 0, len(m.rules))
	for id := range m.rules {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		m.applyLocked(m.rules[id])
	}
	m.applyAskLocked()
	log.Infof("firewall: WFP oturumu açıldı, %d kural", len(m.rules))
}

func (m *Manager) closeLocked() {
	if m.eng == nil {
		return
	}
	m.unsubscribeLocked()
	m.removeAskLocked()
	_ = m.eng.Close() // dynamic session: Windows removes all our filters
	m.eng = nil
	m.state = map[int64]*applied{}
}

func layers(dir string, v6 bool) []windows.GUID {
	var out []windows.GUID
	if dir == DirOut || dir == DirBoth {
		if v6 {
			out = append(out, wfp.LayerALEAuthConnectV6)
		} else {
			out = append(out, wfp.LayerALEAuthConnectV4)
		}
	}
	if dir == DirIn || dir == DirBoth {
		if v6 {
			out = append(out, wfp.LayerALEAuthRecvAcceptV6)
		} else {
			out = append(out, wfp.LayerALEAuthRecvAcceptV4)
		}
	}
	return out
}

// addPrefixLocked blocks one prefix in the rule's directions, inside an open transaction.
func (m *Manager) addPrefixLocked(r *Rule, p netip.Prefix) ([]uint64, error) {
	var ids []uint64
	for _, l := range layers(r.Direction, p.Addr().Is6()) {
		pp := p
		id, err := m.eng.Add(wfp.Spec{Name: fmt.Sprintf("Dockport kural %d: %s", r.ID, r.Target), Layer: l, Weight: weightIPBlock, Remote: &pp})
		if err != nil {
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// applyLocked installs the filters of one rule (removing old ones first).
func (m *Manager) applyLocked(r *Rule) {
	m.removeLocked(r.ID)
	if m.eng == nil || !r.Enabled {
		return
	}
	st := &applied{domainIPs: map[netip.Addr][]uint64{}}
	m.state[r.ID] = st
	if err := m.eng.Begin(); err != nil {
		st.err = err.Error()
		return
	}
	err := func() error {
		switch r.Kind {
		case KindApp:
			appID, err := wfp.AppID(r.Target)
			if err != nil {
				return err
			}
			switch r.Action {
			case ActionAllow:
				// Permit only: lets the app pass ask mode; never blocks anything.
				for _, l := range []windows.GUID{wfp.LayerALEAuthConnectV4, wfp.LayerALEAuthConnectV6} {
					id, err := m.eng.Add(wfp.Spec{Name: fmt.Sprintf("Dockport kural %d: izin %s", r.ID, r.Target), Layer: l, Permit: true, Weight: weightAllow, AppID: appID})
					if err != nil {
						return err
					}
					st.filters = append(st.filters, id)
				}
				return nil
			case ActionBlock, ActionLANOnly:
			default:
				return fmt.Errorf("bilinmeyen eylem %q", r.Action) // never turn an unknown action into a block
			}
			for _, v6 := range []bool{false, true} {
				for _, l := range layers(r.Direction, v6) {
					allow := loopbackPrefixes
					if r.Action == ActionLANOnly {
						allow = lanPrefixes
					}
					{
						for _, p := range allow {
							if p.Addr().Is6() != v6 {
								continue
							}
							pp := p
							id, err := m.eng.Add(wfp.Spec{Name: fmt.Sprintf("Dockport kural %d: yerel izin %s", r.ID, p), Layer: l, Permit: true, Weight: weightLANPermit, AppID: appID, Remote: &pp})
							if err != nil {
								return err
							}
							st.filters = append(st.filters, id)
						}
					}
					id, err := m.eng.Add(wfp.Spec{Name: fmt.Sprintf("Dockport kural %d: %s", r.ID, r.Target), Layer: l, Weight: weightBlock, AppID: appID})
					if err != nil {
						return err
					}
					st.filters = append(st.filters, id)
				}
			}
		case KindIP:
			p := netip.MustParsePrefix(r.Target)
			ids, err := m.addPrefixLocked(r, p)
			st.filters = append(st.filters, ids...)
			return err
		case KindDomain:
			// IPs are added as they are resolved (see resolveDomain / OnDNS).
		}
		return nil
	}()
	if err != nil {
		m.eng.Abort()
		st.filters, st.err = nil, err.Error()
		log.Warningf("firewall: kural %d uygulanamadı: %s", r.ID, err)
		return
	}
	if err := m.eng.Commit(); err != nil {
		st.filters, st.err = nil, err.Error()
		return
	}
	m.setOwners(st.filters, r.ID)
	if r.Kind == KindDomain {
		go m.resolveDomain(r.ID, r.Target)
	} else if r.Action != ActionAllow {
		go m.killMatching(r)
	}
}

func (m *Manager) removeLocked(id int64) {
	st := m.state[id]
	delete(m.state, id)
	if st == nil || m.eng == nil {
		return
	}
	all := append([]uint64(nil), st.filters...)
	for _, ids := range st.domainIPs {
		all = append(all, ids...)
	}
	m.dropOwners(all)
	for _, f := range all {
		if err := m.eng.Delete(f); err != nil {
			log.Warningf("firewall: filtre %d silinemedi: %s", f, err)
		}
	}
}

// addDomainIPs blocks newly learned IPs of a domain rule.
func (m *Manager) addDomainIPs(ruleID int64, ips []netip.Addr) {
	m.mu.Lock()
	r := m.rules[ruleID]
	st := m.state[ruleID]
	if r == nil || st == nil || m.eng == nil || !r.Enabled {
		m.mu.Unlock()
		return
	}
	var added []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if _, ok := st.domainIPs[ip]; ok || !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		ids, err := m.addPrefixLocked(r, netip.PrefixFrom(ip, ip.BitLen()))
		if err != nil {
			st.err = err.Error()
			continue
		}
		st.domainIPs[ip] = ids
		m.setOwners(ids, ruleID)
		added = append(added, ip)
	}
	m.mu.Unlock()
	if len(added) > 0 {
		log.Infof("firewall: %s için %d IP engellendi", r.Target, len(added))
		m.killConns(func(e *monitor.Entry) bool {
			a, err := netip.ParseAddr(e.RemoteIP)
			if err != nil || !outbound(r.Direction, e) {
				return false
			}
			for _, ip := range added {
				if a.Unmap() == ip {
					return true
				}
			}
			return false
		})
	}
}

func (m *Manager) resolveDomain(ruleID int64, domain string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var ips []netip.Addr
	for _, name := range []string{domain, "www." + domain} {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		if err == nil {
			ips = append(ips, addrs...)
		}
	}
	m.addDomainIPs(ruleID, ips)
}

// OnDNS is called for every completed DNS query (from ETW). Non-blocking.
func (m *Manager) OnDNS(name string, cnames []string, ips []netip.Addr) {
	if len(ips) == 0 {
		return
	}
	select {
	case m.dnsCh <- dnsEvent{names: append([]string{name}, cnames...), ips: ips}:
	default: // never block the ETW thread
	}
}

func matchDomain(rule, name string) bool {
	return name == rule || strings.HasSuffix(name, "."+rule)
}

func (m *Manager) worker(ctx context.Context) {
	t := time.NewTicker(domainRefresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case d := <-m.askSt.dropCh:
			m.handleDrop(d)
		case ev := <-m.dnsCh:
			m.mu.Lock()
			var hits []int64
			for id, r := range m.rules {
				if r.Kind != KindDomain || !r.Enabled {
					continue
				}
				for _, n := range ev.names {
					if matchDomain(r.Target, n) {
						hits = append(hits, id)
						break
					}
				}
			}
			m.mu.Unlock()
			for _, id := range hits {
				m.addDomainIPs(id, ev.ips)
			}
		case <-t.C:
			m.mu.Lock()
			var doms []*Rule
			for _, r := range m.rules {
				if r.Kind == KindDomain && r.Enabled {
					doms = append(doms, r)
				}
			}
			m.mu.Unlock()
			for _, r := range doms {
				m.resolveDomain(r.ID, r.Target)
			}
		}
	}
}

func outbound(dir string, e *monitor.Entry) bool {
	switch dir {
	case DirOut:
		return e.Direction == monitor.Outbound
	case DirIn:
		return e.Direction == monitor.Inbound
	}
	return true
}

// killMatching resets existing IPv4 TCP connections that the new rule blocks.
// WFP ALE filters only judge new connections; SetTcpEntry closes old ones.
// (IPv6 connections cannot be reset this way.)
func (m *Manager) killMatching(r *Rule) {
	switch r.Kind {
	case KindApp:
		m.killConns(func(e *monitor.Entry) bool {
			if !strings.EqualFold(e.Process.Path, r.Target) || !outbound(r.Direction, e) {
				return false
			}
			a, err := netip.ParseAddr(e.RemoteIP)
			if err != nil || a.Unmap().IsLoopback() {
				return false
			}
			if r.Action == ActionLANOnly {
				return !isLAN(a.Unmap())
			}
			return true
		})
	case KindIP:
		p := netip.MustParsePrefix(r.Target)
		m.killConns(func(e *monitor.Entry) bool {
			a, err := netip.ParseAddr(e.RemoteIP)
			return err == nil && p.Contains(a.Unmap()) && outbound(r.Direction, e)
		})
	}
}

var procSetTcpEntry = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SetTcpEntry")

type mibTCPRow struct {
	State, LocalAddr, LocalPort, RemoteAddr, RemotePort uint32
}

func (m *Manager) killConns(match func(*monitor.Entry) bool) {
	mon := monitor.New()
	entries, err := mon.Snapshot(monitor.Options{})
	if err != nil {
		return
	}
	n := 0
	for _, e := range entries {
		if e.Protocol != "tcp" || e.IPVersion != 4 || !match(e) {
			continue
		}
		la, _ := netip.ParseAddr(e.LocalIP)
		ra, _ := netip.ParseAddr(e.RemoteIP)
		l4, r4 := la.As4(), ra.As4()
		row := mibTCPRow{
			State:      12, // MIB_TCP_STATE_DELETE_TCB
			LocalAddr:  binary.LittleEndian.Uint32(l4[:]),
			LocalPort:  uint32(e.LocalPort>>8 | e.LocalPort<<8&0xff00),
			RemoteAddr: binary.LittleEndian.Uint32(r4[:]),
			RemotePort: uint32(e.RemotePort>>8 | e.RemotePort<<8&0xff00),
		}
		if r, _, _ := procSetTcpEntry.Call(uintptrOf(&row)); r == 0 {
			n++
		}
	}
	if n > 0 {
		log.Infof("firewall: %d mevcut TCP bağlantısı kapatıldı", n)
	}
}

// ---- public API ----

// Status is the firewall state for the API.
type Status struct {
	Enabled     bool    `json:"enabled"`
	EngineOpen  bool    `json:"engineOpen"`
	EngineError string  `json:"engineError,omitempty"`
	Filters     int     `json:"filters"`
	Rules       []*Rule `json:"rules"`
}

// Status returns rules with runtime state verified against the WFP engine.
func (m *Manager) Status() *Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := &Status{Enabled: m.enabled, EngineOpen: m.eng != nil, EngineError: m.engErr, Rules: []*Rule{}}
	for _, r := range m.rules {
		c := *r
		if st := m.state[r.ID]; st != nil {
			c.Error = st.err
			ids := append([]uint64(nil), st.filters...)
			for ip, fids := range st.domainIPs {
				ids = append(ids, fids...)
				c.ResolvedIPs = append(c.ResolvedIPs, ip.String())
			}
			sort.Strings(c.ResolvedIPs)
			for _, id := range ids {
				if m.eng != nil && m.eng.Exists(id) {
					c.Filters++
				}
			}
		}
		s.Filters += c.Filters
		s.Rules = append(s.Rules, &c)
	}
	sort.Slice(s.Rules, func(i, j int) bool { return s.Rules[i].ID > s.Rules[j].ID })
	return s
}

func describe(r *Rule) string {
	kind := map[string]string{KindApp: "Uygulama", KindIP: "IP", KindDomain: "Domain"}[r.Kind]
	act := "engelle"
	if r.Action == ActionLANOnly {
		act = "yalnızca yerel ağ"
	} else if r.Action == ActionAllow {
		act = "izin ver"
	}
	return fmt.Sprintf("%s %s (%s, %s)", kind, r.Target, act, r.Direction)
}

func (m *Manager) tx(fn func(tx *sql.Tx) error) error {
	tx, err := m.st.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (m *Manager) duplicateLocked(r *Rule) bool {
	for _, x := range m.rules {
		if x.ID != r.ID && conflicts(x, r) {
			return true
		}
	}
	return false
}

// Create adds a rule.
func (m *Manager) Create(r Rule) (*Rule, error) {
	r.ID = 0
	if err := Normalize(&r, m.selfPath); err != nil {
		return nil, err
	}
	now := time.Now()
	r.Created, r.Updated = now, now
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.duplicateLocked(&r) {
		return nil, errors.New("bu hedef için çakışan bir kural zaten var")
	}
	err := m.tx(func(tx *sql.Tx) error {
		if err := m.st.put(tx, &r); err != nil {
			return err
		}
		return m.st.journal(tx, "create", r.ID, nil, &r, "Eklendi: "+describe(&r))
	})
	if err != nil {
		return nil, err
	}
	if r.Kind == KindApp {
		delete(m.askSt.prompts, strings.ToLower(r.Target))
	}
	m.rules[r.ID] = &r
	m.applyLocked(&r)
	return &r, nil
}

// Patch holds optional updates.
type Patch struct {
	Enabled   *bool   `json:"enabled"`
	Action    *string `json:"action"`
	Direction *string `json:"direction"`
	Note      *string `json:"note"`
}

// Update changes a rule.
func (m *Manager) Update(id int64, p Patch) (*Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.rules[id]
	if old == nil {
		return nil, errors.New("kural bulunamadı")
	}
	r := *old
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
	if p.Action != nil {
		r.Action = *p.Action
	}
	if p.Direction != nil {
		r.Direction = *p.Direction
	}
	if p.Note != nil {
		r.Note = *p.Note
	}
	if err := Normalize(&r, m.selfPath); err != nil {
		return nil, err
	}
	if m.duplicateLocked(&r) {
		return nil, errors.New("bu hedef için çakışan bir kural zaten var")
	}
	r.Updated = time.Now()
	summary := "Değiştirildi: " + describe(&r)
	if p.Enabled != nil && *p.Enabled != old.Enabled {
		summary = map[bool]string{true: "Etkinleştirildi: ", false: "Devre dışı: "}[r.Enabled] + describe(&r)
	}
	err := m.tx(func(tx *sql.Tx) error {
		if err := m.st.put(tx, &r); err != nil {
			return err
		}
		return m.st.journal(tx, "update", id, old, &r, summary)
	})
	if err != nil {
		return nil, err
	}
	m.rules[id] = &r
	m.applyLocked(&r)
	return &r, nil
}

// Delete removes a rule.
func (m *Manager) Delete(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.rules[id]
	if old == nil {
		return errors.New("kural bulunamadı")
	}
	err := m.tx(func(tx *sql.Tx) error {
		if err := m.st.del(tx, id); err != nil {
			return err
		}
		return m.st.journal(tx, "delete", id, old, nil, "Silindi: "+describe(old))
	})
	if err != nil {
		return err
	}
	m.removeLocked(id)
	delete(m.rules, id)
	return nil
}

// SetEnabled turns enforcement on or off (rules are kept).
func (m *Manager) SetEnabled(on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if on == m.enabled {
		return nil
	}
	err := m.tx(func(tx *sql.Tx) error {
		if err := m.st.setSetting(tx, "enabled", map[bool]string{true: "1", false: "0"}[on]); err != nil {
			return err
		}
		return m.st.journal(tx, "toggle", 0, m.enabled, on, map[bool]string{true: "Güvenlik duvarı açıldı", false: "Güvenlik duvarı kapatıldı"}[on])
	})
	if err != nil {
		return err
	}
	m.enabled = on
	if on {
		m.openLocked()
	} else {
		m.closeLocked()
	}
	return nil
}

func (m *Manager) snapshotLocked() []*Rule {
	out := make([]*Rule, 0, len(m.rules))
	for _, r := range m.rules {
		c := *r
		c.Filters, c.ResolvedIPs, c.Error = 0, nil, ""
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// replaceAllLocked swaps the full rule set (import / undo of import).
func (m *Manager) replaceAllLocked(tx *sql.Tx, rules []*Rule) error {
	if _, err := tx.Exec(`DELETE FROM fw_rules`); err != nil {
		return err
	}
	for _, r := range rules {
		if err := m.st.put(tx, r); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) reloadLocked(rules []*Rule) {
	for id := range m.rules {
		m.removeLocked(id)
	}
	m.rules = map[int64]*Rule{}
	for _, r := range rules {
		m.rules[r.ID] = r
		m.applyLocked(r)
	}
}

// Export returns the rule set (backup).
func (m *Manager) Export() []*Rule {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

// Import replaces (or merges) the rule set. Invalid rules abort the import.
func (m *Manager) Import(in []*Rule, replace bool) (int, error) {
	for i, r := range in {
		if err := Normalize(r, m.selfPath); err != nil {
			return 0, fmt.Errorf("kural %d: %w", i+1, err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	before := m.snapshotLocked()
	next := []*Rule{}
	if !replace {
		next = append(next, before...)
	}
	now := time.Now()
	added := 0
	for _, r := range in {
		c := *r
		c.ID, c.Created, c.Updated = 0, now, now
		dup := false
		for _, x := range next {
			if conflicts(x, &c) {
				dup = true
			}
		}
		if !dup {
			next = append(next, &c)
			added++
		}
	}
	err := m.tx(func(tx *sql.Tx) error {
		if err := m.replaceAllLocked(tx, next); err != nil {
			return err
		}
		return m.st.journal(tx, "import", 0, before, next, fmt.Sprintf("İçe aktarıldı: %d kural (%s)", added, map[bool]string{true: "değiştir", false: "ekle"}[replace]))
	})
	if err != nil {
		return 0, err
	}
	m.reloadLocked(next)
	return added, nil
}

// Changes lists the journal, newest first.
func (m *Manager) Changes(limit int) ([]*Change, error) { return m.st.changes(limit) }

// Undo reverts the most recent change that has not been undone.
func (m *Manager) Undo() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var (
		cid           int64
		op, summary   string
		ruleID        int64
		before, after string
	)
	err := m.st.db.QueryRow(`SELECT id, op, COALESCE(rule_id,0), COALESCE(before,'null'), COALESCE(after,'null'), summary FROM fw_changes
		WHERE undone = 0 AND op != 'undo' ORDER BY id DESC LIMIT 1`).Scan(&cid, &op, &ruleID, &before, &after, &summary)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("geri alınacak değişiklik yok")
	} else if err != nil {
		return "", err
	}
	var apply func()
	err = m.tx(func(tx *sql.Tx) error {
		switch op {
		case "create":
			if err := m.st.del(tx, ruleID); err != nil {
				return err
			}
			apply = func() { m.removeLocked(ruleID); delete(m.rules, ruleID) }
		case "delete", "update":
			var r Rule
			if err := json.Unmarshal([]byte(before), &r); err != nil {
				return err
			}
			if err := m.st.put(tx, &r); err != nil {
				return err
			}
			apply = func() { m.rules[r.ID] = &r; m.applyLocked(&r) }
		case "toggle":
			var on bool
			if err := json.Unmarshal([]byte(before), &on); err != nil {
				return err
			}
			if err := m.st.setSetting(tx, "enabled", map[bool]string{true: "1", false: "0"}[on]); err != nil {
				return err
			}
			apply = func() {
				m.enabled = on
				if on {
					m.openLocked()
				} else {
					m.closeLocked()
				}
			}
		case "ask":
			var err error
			apply, err = m.undoAsk(tx, before, after)
			if err != nil {
				return err
			}
		case "askauto":
			var err error
			apply, err = m.undoAskAuto(tx, before)
			if err != nil {
				return err
			}
		case "import":
			var rules []*Rule
			if err := json.Unmarshal([]byte(before), &rules); err != nil {
				return err
			}
			if err := m.replaceAllLocked(tx, rules); err != nil {
				return err
			}
			apply = func() { m.reloadLocked(rules) }
		default:
			return fmt.Errorf("geri alınamayan işlem %q", op)
		}
		if _, err := tx.Exec(`UPDATE fw_changes SET undone = 1 WHERE id = ?`, cid); err != nil {
			return err
		}
		return m.st.journal(tx, "undo", ruleID, nil, nil, "Geri alındı: "+summary)
	})
	if err != nil {
		return "", err
	}
	apply()
	return summary, nil
}

func uintptrOf(r *mibTCPRow) uintptr { return uintptr(unsafe.Pointer(r)) }

// conflicts: same target with overlapping directions. For apps the action is
// ignored too (a "block" and a "lan-only" rule for one exe would contradict).
func conflicts(a, b *Rule) bool {
	if a.Kind != b.Kind || !strings.EqualFold(a.Target, b.Target) {
		return false
	}
	if a.Kind != KindApp && a.Action != b.Action {
		return false
	}
	return a.Direction == b.Direction || a.Direction == DirBoth || b.Direction == DirBoth
}
