//go:build windows

// Package tracker merges real-time ETW network/DNS events with the IP Helper
// socket table into one live flow table, annotates flows with the domain the
// owning process resolved, and hands finished/changed flows to the history.
package tracker

import (
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"dockport/internal/etw"
	"dockport/internal/monitor"
)

const (
	tcpGoneGrace = 5 * time.Second  // TCP flow absent from table and ETW-silent → ended
	udpIdle      = 60 * time.Second // UDP flow without packets → ended
	dnsUDPIdle   = 10 * time.Second // DNS exchanges are one request/response
	dnsTTL       = 2 * time.Hour    // how long an IP→domain mapping is trusted
	dnsRingSize  = 2000
)

// Flow is one connection (TCP) or flow (UDP local↔remote pair).
type Flow struct {
	ID        int64               `json:"id"`
	Protocol  string              `json:"protocol"`
	Direction monitor.Direction   `json:"direction"`
	Local     netip.AddrPort      `json:"local"`
	Remote    netip.AddrPort      `json:"remote"`
	Domain    string              `json:"domain,omitempty"`
	Process   monitor.ProcessInfo `json:"process"`
	Started   time.Time           `json:"started"`
	LastSeen  time.Time           `json:"lastSeen"`
	Ended     *time.Time          `json:"ended,omitempty"`
	BytesSent uint64              `json:"bytesSent"`
	BytesRecv uint64              `json:"bytesRecv"`
	// Source tells how the flow was first observed: "etw" or "table"
	// (already open when Dockport started).
	Source string `json:"source"`

	// Enrichment, filled by the API layer from local intel data (not stored).
	Country string   `json:"country,omitempty"`
	ASN     uint32   `json:"asn,omitempty"`
	Org     string   `json:"org,omitempty"`
	Lists   []string `json:"lists,omitempty"`
	Verdict string   `json:"verdict,omitempty"` // deciding firewall rule (live connections, API layer)

	key   string
	orig  *Flow // live flow this copy was taken from (batch copies only)
	dirty bool
}

// DNSRecord is a completed DNS query attributed to a process.
type DNSRecord struct {
	ID      int64               `json:"id"`
	Time    time.Time           `json:"time"`
	Process monitor.ProcessInfo `json:"process"`
	Domain  string              `json:"domain"`
	QType   uint32              `json:"qtype"`
	Status  uint32              `json:"status"`
	IPs     []string            `json:"ips"`
	CNAMEs  []string            `json:"cnames,omitempty"`
	Lists   []string            `json:"lists,omitempty"` // filled by the API layer
}

type dnsEntry struct {
	domain  string
	expires time.Time
}

// Sink receives batches for persistence. Called from a single goroutine.
type Sink interface {
	SaveFlows(flows []*Flow) error // inserts flows with ID==0, updates others
	SaveDNS(recs []*DNSRecord) error
}

// Stats are counters for the status API.
type Stats struct {
	NetEvents   atomic.Uint64
	DNSEvents   atomic.Uint64
	ParseErrors atomic.Uint64
}

// Tracker is the live connection table.
type Tracker struct {
	mu      sync.Mutex
	flows   map[string]*Flow
	ended   []*Flow
	byPID   map[int]map[netip.Addr]dnsEntry
	global  map[netip.Addr]dnsEntry
	dnsRing []*DNSRecord
	dnsNew  []*DNSRecord

	mon   *monitor.Monitor
	procs *monitor.ProcessResolver
	sink  Sink
	Stats Stats

	// DNSHook, if set, receives every DNS answer (firewall domain rules). Must not block.
	DNSHook func(name string, cnames []string, ips []netip.Addr)
	// DNSRecordHook, if set, sees every DNS record (notifications). Called with
	// the tracker lock held: must be cheap and must not call the tracker.
	DNSRecordHook func(*DNSRecord)
}

// New creates a tracker. sink may be nil (no persistence).
func New(sink Sink) *Tracker {
	m := monitor.New()
	return &Tracker{
		flows:  map[string]*Flow{},
		byPID:  map[int]map[netip.Addr]dnsEntry{},
		global: map[netip.Addr]dnsEntry{},
		mon:    m,
		procs:  m.Procs(),
		sink:   sink,
	}
}

func flowKey(proto string, pid int, l, r netip.AddrPort) string {
	return proto + "|" + strconv.Itoa(pid) + "|" + l.String() + "|" + r.String()
}

// OnEvent is the ETW callback. It must stay cheap.
func (t *Tracker) OnEvent(r *etw.EventRecord) {
	switch r.EventHeader.ProviderID {
	case etw.KernelNetworkGUID:
		ev, ok := etw.ParseNet(r)
		if !ok {
			t.Stats.ParseErrors.Add(1)
			return
		}
		t.Stats.NetEvents.Add(1)
		t.onNet(ev)
	case etw.KernelProcessGUID:
		switch r.EventHeader.EventDescriptor.ID {
		case etw.ProcessStart:
			if ev, err := etw.ParseProcessStart(r); err == nil {
				t.procs.Learn(ev.PID, ev.ImagePath)
			} else {
				t.Stats.ParseErrors.Add(1)
			}
		case etw.ProcessStop:
			if b, err := etw.Property(r, "ProcessID"); err == nil && len(b) >= 4 {
				t.procs.Exited(int(uint32(b[0])|uint32(b[1])<<8|uint32(b[2])<<16|uint32(b[3])<<24), r.Time())
			}
		}
	case etw.DNSClientGUID:
		ev, err := etw.ParseDNS(r)
		if err != nil {
			t.Stats.ParseErrors.Add(1)
			return
		}
		t.Stats.DNSEvents.Add(1)
		t.onDNS(ev)
	}
}

func (t *Tracker) onNet(ev *etw.NetEvent) {
	k := flowKey(ev.Proto, ev.PID, ev.Local, ev.Remote)
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[k]
	if !ok {
		if ev.Kind == etw.NetDisconnect {
			return // close of a flow we never saw open
		}
		dir := monitor.Outbound
		if ev.Kind == etw.NetAccept || (ev.Proto == "udp" && ev.Kind == etw.NetRecv && !udpClient(ev.Local, ev.Remote)) {
			dir = monitor.Inbound
		}
		f = &Flow{
			Protocol: ev.Proto, Direction: dir, Local: ev.Local, Remote: ev.Remote,
			Process: t.procs.Resolve(ev.PID), Started: ev.Time, Source: "etw", key: k,
		}
		f.Domain = t.lookupDomainLocked(ev.PID, ev.Remote.Addr(), ev.Time)
		t.flows[k] = f
	}
	f.LastSeen = ev.Time
	f.dirty = true
	switch ev.Kind {
	case etw.NetSend:
		f.BytesSent += uint64(ev.Size)
	case etw.NetRecv:
		f.BytesRecv += uint64(ev.Size)
	case etw.NetAccept:
		f.Direction = monitor.Inbound
	case etw.NetDisconnect:
		t.endLocked(f, ev.Time)
	}
}

func (t *Tracker) onDNS(ev *etw.DNSEvent) {
	rec := &DNSRecord{
		Time: ev.Time, Process: t.procs.Resolve(ev.PID), Domain: ev.Name,
		QType: ev.Type, Status: ev.Status, CNAMEs: ev.CNAMEs, IPs: []string{},
	}
	exp := ev.Time.Add(dnsTTL)
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.byPID[ev.PID]
	if m == nil {
		m = map[netip.Addr]dnsEntry{}
		t.byPID[ev.PID] = m
	}
	for _, ip := range ev.IPs {
		rec.IPs = append(rec.IPs, ip.String())
		m[ip] = dnsEntry{ev.Name, exp}
		t.global[ip] = dnsEntry{ev.Name, exp}
	}
	t.dnsRing = append(t.dnsRing, rec)
	if len(t.dnsRing) > dnsRingSize {
		t.dnsRing = t.dnsRing[len(t.dnsRing)-dnsRingSize:]
	}
	t.dnsNew = append(t.dnsNew, rec)
	if t.DNSHook != nil {
		t.DNSHook(ev.Name, ev.CNAMEs, ev.IPs)
	}
	if t.DNSRecordHook != nil {
		t.DNSRecordHook(rec)
	}

	// Annotate already-open flows that were missing a domain (the DNS event
	// can be delivered slightly after the connect event).
	if len(ev.IPs) > 0 {
		for _, f := range t.flows {
			if f.Domain == "" && f.Process.PID == ev.PID {
				for _, ip := range ev.IPs {
					if f.Remote.Addr() == ip {
						f.Domain = ev.Name
						f.dirty = true
					}
				}
			}
		}
	}
}

// lookupDomainLocked prefers the mapping resolved by the same process and
// falls back to any process's mapping (e.g. apps sharing a resolver).
func (t *Tracker) lookupDomainLocked(pid int, ip netip.Addr, now time.Time) string {
	if m := t.byPID[pid]; m != nil {
		if e, ok := m[ip]; ok && now.Before(e.expires) {
			return e.domain
		}
	}
	if e, ok := t.global[ip]; ok && now.Before(e.expires) {
		return e.domain
	}
	return ""
}

func (t *Tracker) endLocked(f *Flow, at time.Time) {
	if f.Ended != nil {
		return
	}
	e := at
	f.Ended = &e
	f.dirty = true
	delete(t.flows, f.key)
	t.ended = append(t.ended, f)
}

// Tick reconciles with the socket table, expires flows and flushes to the sink.
// Call it periodically (e.g. every second) from one goroutine.
func (t *Tracker) Tick(now time.Time) error {
	entries, err := t.mon.Snapshot(monitor.Options{})
	if err != nil {
		return err
	}
	present := make(map[string]struct{}, len(entries))

	t.mu.Lock()
	for _, e := range entries {
		l, _ := netip.ParseAddr(e.LocalIP)
		r, _ := netip.ParseAddr(e.RemoteIP)
		lp, rp := netip.AddrPortFrom(l.Unmap(), e.LocalPort), netip.AddrPortFrom(r.Unmap(), e.RemotePort)
		k := flowKey("tcp", e.Process.PID, lp, rp)
		present[k] = struct{}{}
		f, ok := t.flows[k]
		if !ok {
			f = &Flow{
				Protocol: "tcp", Direction: e.Direction, Local: lp, Remote: rp,
				Process: e.Process, Started: now, Source: "table", key: k, dirty: true,
			}
			f.Domain = t.lookupDomainLocked(e.Process.PID, rp.Addr(), now)
			t.flows[k] = f
		} else if f.Direction == monitor.Outbound && e.Direction == monitor.Inbound {
			f.Direction = monitor.Inbound
			f.dirty = true
		}
		if f.LastSeen.Before(now) {
			f.LastSeen = now
		}
	}
	for k, f := range t.flows {
		switch f.Protocol {
		case "tcp":
			if _, ok := present[k]; !ok && now.Sub(f.LastSeen) > tcpGoneGrace {
				t.endLocked(f, f.LastSeen)
			}
		case "udp":
			idle := udpIdle
			if f.Remote.Port() == 53 || f.Local.Port() == 53 {
				idle = dnsUDPIdle
			}
			if now.Sub(f.LastSeen) > idle {
				t.endLocked(f, f.LastSeen)
			}
		}
	}
	// Drop expired DNS mappings and mappings of exited processes.
	for ip, e := range t.global {
		if now.After(e.expires) {
			delete(t.global, ip)
		}
	}
	for pid, m := range t.byPID {
		for ip, e := range m {
			if now.After(e.expires) {
				delete(m, ip)
			}
		}
		if len(m) == 0 {
			delete(t.byPID, pid)
		}
	}

	t.procs.PruneLearned(now.Add(-2 * time.Minute))

	// Events can arrive before the matching process-start event (ETW buffers
	// per CPU); retry naming processes that were unknown at event time.
	fix := func(p *monitor.ProcessInfo) bool {
		if p.Path != "" || p.PID == 0 || p.PID == 4 {
			return false
		}
		if n := t.procs.Resolve(p.PID); n.Path != "" {
			*p = n
			return true
		}
		return false
	}
	for _, f := range t.flows {
		if fix(&f.Process) {
			f.dirty = true
		}
	}
	for _, f := range t.ended {
		fix(&f.Process)
	}
	for _, r := range t.dnsNew {
		fix(&r.Process)
	}

	var batch []*Flow
	for _, f := range t.flows {
		if f.dirty {
			f.dirty = false
			c := *f
			c.orig = f
			batch = append(batch, &c)
		}
	}
	ended := t.ended
	t.ended = nil
	for _, f := range ended {
		f.dirty = false
		c := *f
		c.orig = f
		batch = append(batch, &c)
	}
	dns := t.dnsNew
	t.dnsNew = nil
	t.mu.Unlock()

	if t.sink == nil {
		return nil
	}
	if err := t.sink.SaveDNS(dns); err != nil {
		return err
	}
	if err := t.sink.SaveFlows(batch); err != nil {
		return err
	}
	// Write back IDs assigned to new rows.
	t.mu.Lock()
	for _, c := range batch {
		if c.orig.ID == 0 {
			c.orig.ID = c.ID
		}
	}
	t.mu.Unlock()
	return nil
}

// Flows returns a copy of the live flows, newest first.
func (t *Tracker) Flows() []*Flow {
	t.mu.Lock()
	out := make([]*Flow, 0, len(t.flows))
	for _, f := range t.flows {
		c := *f
		out = append(out, &c)
	}
	t.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out
}

// RecentDNS returns up to n recent DNS records, newest first.
func (t *Tracker) RecentDNS(n int) []*DNSRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n <= 0 || n > len(t.dnsRing) {
		n = len(t.dnsRing)
	}
	out := make([]*DNSRecord, 0, n)
	for i := len(t.dnsRing) - 1; i >= len(t.dnsRing)-n; i-- {
		out = append(out, t.dnsRing[i])
	}
	return out
}

// udpClient: a datagram between a local high port and a remote service port
// (DNS, QUIC/HTTPS, NTP, ...) belongs to a session this host started, even when
// the first event we see is a receive (e.g. QUIC sessions open before start).
func udpClient(local, remote netip.AddrPort) bool {
	return remote.Port() > 0 && remote.Port() < 1024 && local.Port() >= 1024
}

// DomainOf returns the domain an address was recently resolved from ("" if unknown).
func (t *Tracker) DomainOf(ip netip.Addr) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lookupDomainLocked(-1, ip.Unmap(), time.Now())
}
