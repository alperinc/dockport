//go:build windows

package firewall

// Blocked attempts and verdicts ("why was this blocked / allowed").
//
// While the engine is open Dockport subscribes to WFP classify-drop events and
// keeps only the ones caused by its own block filters (each filter id maps to
// the rule that created it, or to ask mode). Explain answers, for a live
// connection, which Dockport rule decides it under the current rules.

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"dockport/internal/log"
	"dockport/internal/wfp"
)

const (
	blockedRing  = 1000
	blockedMerge = 10 * time.Second // repeats of the same attempt are counted, not listed
)

// Blocked is a connection attempt stopped by a Dockport filter.
type Blocked struct {
	Time     time.Time  `json:"time"`
	Last     time.Time  `json:"last"`
	Count    int        `json:"count"`
	Path     string     `json:"path,omitempty"`
	Name     string     `json:"name"`
	Protocol string     `json:"protocol"`
	Remote   string     `json:"remote,omitempty"`
	RemoteIP netip.Addr `json:"-"`
	RuleID   int64      `json:"ruleId,omitempty"`
	Reason   string     `json:"reason"`
}

func (m *Manager) setOwners(ids []uint64, owner int64) {
	a := m.askSt
	a.ownMu.Lock()
	for _, id := range ids {
		a.owners[id] = owner
	}
	a.ownMu.Unlock()
}

func (m *Manager) dropOwners(ids []uint64) {
	a := m.askSt
	a.ownMu.Lock()
	for _, id := range ids {
		delete(a.owners, id)
	}
	a.ownMu.Unlock()
}

func (m *Manager) clearOwners() {
	a := m.askSt
	a.ownMu.Lock()
	a.owners = map[uint64]int64{}
	a.ownMu.Unlock()
}

// subscribeLocked starts drop-event delivery for the open engine.
func (m *Manager) subscribeLocked() {
	a := m.askSt
	if m.eng == nil || a.stop != nil {
		return
	}
	a.collect, _ = m.eng.CollectingNetEvents()
	stop, err := m.eng.SubscribeDrops(m.onDrop)
	if err != nil {
		a.err = "engelleme olayları: " + err.Error()
		log.Warningf("firewall: %s", a.err)
		return
	}
	a.stop = stop
}

func (m *Manager) unsubscribeLocked() {
	a := m.askSt
	if a.stop != nil {
		a.stop()
		a.stop = nil
	}
	m.clearOwners()
}

// dropPath translates the WFP application id of a drop to a file path.
func (m *Manager) dropPath(d wfp.Drop) string {
	if d.AppID == "" {
		return ""
	}
	a := m.askSt
	m.mu.Lock()
	if a.devices == nil {
		a.devices = wfp.DevicePaths()
	}
	p := wfp.DOSPath(d.AppID, a.devices)
	if p == "" {
		a.devices = wfp.DevicePaths() // drive added since
		p = wfp.DOSPath(d.AppID, a.devices)
	}
	m.mu.Unlock()
	if p == "" {
		return ""
	}
	return canonicalPath(p)
}

func (m *Manager) recordBlocked(d wfp.Drop, owner int64, path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.askSt
	b := &Blocked{Time: d.Time, Last: d.Time, Count: 1, Path: path, Protocol: protoName(d.Protocol)}
	switch {
	case path != "":
		b.Name = filepath.Base(path)
	case d.AppID == "system":
		b.Name = "System (çekirdek)"
	case d.AppID != "":
		b.Name = d.AppID
	default:
		b.Name = "System (çekirdek)"
	}
	if d.Remote.IsValid() {
		b.Remote, b.RemoteIP = d.Remote.String(), d.Remote.Addr()
	}
	if owner == askOwner {
		b.Reason = "Sor modu: kuralı yok, izin bekliyor"
	} else if r := m.rules[owner]; r != nil {
		b.RuleID = r.ID
		b.Reason = fmt.Sprintf("Kural %d: %s", r.ID, describe(r))
	} else {
		b.Reason = "Silinmiş bir kural"
	}
	// Programs retry quickly: merge repeats of the same attempt.
	for i := len(a.blocked) - 1; i >= 0 && i >= len(a.blocked)-20; i-- {
		x := a.blocked[i]
		if d.Time.Sub(x.Last) > blockedMerge {
			break
		}
		if x.Path == b.Path && x.RemoteIP == b.RemoteIP && x.Reason == b.Reason {
			x.Count++
			x.Last = d.Time
			return
		}
	}
	a.blocked = append(a.blocked, b)
	if len(a.blocked) > blockedRing {
		a.blocked = append([]*Blocked(nil), a.blocked[len(a.blocked)-blockedRing:]...)
	}
}

// BlockedList returns recorded blocked attempts, newest first.
func (m *Manager) BlockedList(since time.Time) []*Blocked {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []*Blocked{}
	for i := len(m.askSt.blocked) - 1; i >= 0; i-- {
		b := m.askSt.blocked[i]
		if b.Last.Before(since) {
			break
		}
		c := *b
		out = append(out, &c)
	}
	return out
}

// Explain names the Dockport rule that decides a connection under the
// current rules ("" when the firewall is off). inbound: connection direction.
func (m *Manager) Explain(path string, remote netip.Addr, domain string, inbound bool) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || m.eng == nil {
		return ""
	}
	remote = remote.Unmap()
	if remote.IsLoopback() {
		return "Yerel döngü: her zaman açık"
	}
	dirOK := func(r *Rule) bool {
		return r.Direction == DirBoth || (r.Direction == DirIn) == inbound
	}
	var best *Rule
	for _, r := range m.rules { // IP and domain blocks win over everything (weight 14)
		if !r.Enabled || !dirOK(r) || (best != nil && best.ID < r.ID) {
			continue
		}
		switch r.Kind {
		case KindIP:
			if p, err := netip.ParsePrefix(r.Target); err == nil && p.Contains(remote) {
				best = r
			}
		case KindDomain:
			if domain != "" && matchDomain(r.Target, domain) {
				best = r
			}
		}
	}
	if best != nil {
		return fmt.Sprintf("Kural %d: %s", best.ID, describe(best))
	}
	for _, r := range m.rules {
		if r.Enabled && r.Kind == KindApp && dirOK(r) && strings.EqualFold(r.Target, path) {
			if r.Action == ActionLANOnly && isLAN(remote) {
				return fmt.Sprintf("Kural %d: yalnızca yerel ağ (yerel adres serbest)", r.ID)
			}
			return fmt.Sprintf("Kural %d: %s", r.ID, describe(r))
		}
	}
	if m.ask && !inbound {
		switch {
		case isLAN(remote):
			return "Sor modu: yerel ağ serbest"
		case path == "":
			return "Sor modu: programı bilinmiyor"
		case m.selfPath != "" && strings.EqualFold(path, m.selfPath):
			return "Sor modu: Dockport"
		}
		for _, h := range systemHosts() {
			if strings.EqualFold(h, path) {
				return "Sor modu: Windows servis süreci"
			}
		}
		return "Sor modu: kuralı yok"
	}
	return "Kural yok: varsayılan izin"
}
