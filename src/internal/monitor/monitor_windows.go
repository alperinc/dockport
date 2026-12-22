//go:build windows

// Package monitor builds real-time snapshots of the system's sockets using the
// Windows IP Helper API (via the Portmaster-derived iphelper package) and
// emits connection open/close events by diffing consecutive snapshots.
package monitor

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"time"

	"dockport/internal/iphelper"
	"dockport/internal/socket"
)

// Direction of a connection relative to this machine.
type Direction string

const (
	Outbound Direction = "out"
	Inbound  Direction = "in"
	// Listen marks a bound/listening socket (TCP listener or UDP bind).
	Listen Direction = "listen"
)

// Entry is one socket observed in a snapshot.
type Entry struct {
	Protocol   string      `json:"protocol"` // tcp | udp
	IPVersion  int         `json:"ipVersion"`
	LocalIP    string      `json:"localIp"`
	LocalPort  uint16      `json:"localPort"`
	RemoteIP   string      `json:"remoteIp,omitempty"`
	RemotePort uint16      `json:"remotePort,omitempty"`
	Direction  Direction   `json:"direction"`
	Process    ProcessInfo `json:"process"`
	FirstSeen  time.Time   `json:"firstSeen"`
}

// Key uniquely identifies a socket across snapshots.
func (e *Entry) Key() string {
	return e.Protocol + "|" + strconv.Itoa(e.Process.PID) + "|" +
		net.JoinHostPort(e.LocalIP, strconv.Itoa(int(e.LocalPort))) + "|" +
		net.JoinHostPort(e.RemoteIP, strconv.Itoa(int(e.RemotePort)))
}

func (e *Entry) String() string {
	if e.Direction == Listen {
		return fmt.Sprintf("%-4s %-6s %-22s %-26s pid=%-6d %s", e.Protocol, e.Direction,
			net.JoinHostPort(e.LocalIP, strconv.Itoa(int(e.LocalPort))), "", e.Process.PID, e.Process.Name)
	}
	return fmt.Sprintf("%-4s %-6s %-22s %-26s pid=%-6d %s", e.Protocol, e.Direction,
		net.JoinHostPort(e.LocalIP, strconv.Itoa(int(e.LocalPort))),
		net.JoinHostPort(e.RemoteIP, strconv.Itoa(int(e.RemotePort))),
		e.Process.PID, e.Process.Name)
}

// Monitor keeps state between snapshots.
type Monitor struct {
	procs *ProcessResolver
	prev  map[string]*Entry
	// lastNext is the most recent snapshot, committed to prev by Diff.
	lastNext map[string]*Entry
}

// New creates a monitor.
func New() *Monitor {
	return &Monitor{procs: NewProcessResolver(), prev: map[string]*Entry{}}
}

// Options controls which sockets are included.
type Options struct {
	IncludeListeners bool
	// IncludeTimeWait includes TCP sockets owned by PID 0 (TIME_WAIT etc.).
	IncludeTimeWait bool
}

// Snapshot reads all TCP/UDP tables once.
func (m *Monitor) Snapshot(opt Options) ([]*Entry, error) {
	tcp4c, tcp4l, err := iphelper.GetTCP4Table()
	if err != nil {
		return nil, fmt.Errorf("tcp4 table: %w", err)
	}
	tcp6c, tcp6l, err := iphelper.GetTCP6Table()
	if err != nil {
		return nil, fmt.Errorf("tcp6 table: %w", err)
	}
	udp4, err := iphelper.GetUDP4Table()
	if err != nil {
		return nil, fmt.Errorf("udp4 table: %w", err)
	}
	udp6, err := iphelper.GetUDP6Table()
	if err != nil {
		return nil, fmt.Errorf("udp6 table: %w", err)
	}

	// Listening ports per PID: a TCP connection whose local port is one of the
	// owning process's listening ports was accepted, i.e. it is inbound.
	listening := map[string]struct{}{}
	for _, l := range append(tcp4l, tcp6l...) {
		listening[strconv.Itoa(l.PID)+":"+strconv.Itoa(int(l.Local.Port))] = struct{}{}
	}

	now := time.Now()
	var out []*Entry
	alive := map[int]struct{}{}

	addConn := func(c *socket.ConnectionInfo, v int) {
		if c.PID == 0 && !opt.IncludeTimeWait {
			return
		}
		dir := Outbound
		if _, ok := listening[strconv.Itoa(c.PID)+":"+strconv.Itoa(int(c.Local.Port))]; ok {
			dir = Inbound
		}
		out = append(out, &Entry{
			Protocol: "tcp", IPVersion: v,
			LocalIP: ipString(c.Local.IP), LocalPort: c.Local.Port,
			RemoteIP: ipString(c.Remote.IP), RemotePort: c.Remote.Port,
			Direction: dir, Process: ProcessInfo{PID: c.PID},
		})
	}
	addBind := func(b *socket.BindInfo, proto string, v int) {
		out = append(out, &Entry{
			Protocol: proto, IPVersion: v,
			LocalIP: ipString(b.Local.IP), LocalPort: b.Local.Port,
			Direction: Listen, Process: ProcessInfo{PID: b.PID},
		})
	}

	for _, c := range tcp4c {
		addConn(c, 4)
	}
	for _, c := range tcp6c {
		addConn(c, 6)
	}
	if opt.IncludeListeners {
		for _, l := range tcp4l {
			addBind(l, "tcp", 4)
		}
		for _, l := range tcp6l {
			addBind(l, "tcp", 6)
		}
		// UDP is connectionless: the IP Helper table only exposes local
		// bindings. Remote peers of UDP flows require ETW/WFP (stage 2/4).
		for _, b := range udp4 {
			addBind(b, "udp", 4)
		}
		for _, b := range udp6 {
			addBind(b, "udp", 6)
		}
	}

	next := make(map[string]*Entry, len(out))
	for _, e := range out {
		e.Process = m.procs.Resolve(e.Process.PID)
		alive[e.Process.PID] = struct{}{}
		k := e.Key()
		if p, ok := m.prev[k]; ok {
			e.FirstSeen = p.FirstSeen
		} else {
			e.FirstSeen = now
		}
		next[k] = e
	}
	m.procs.Prune(alive)

	sort.Slice(out, func(i, j int) bool {
		if out[i].Process.Name != out[j].Process.Name {
			return out[i].Process.Name < out[j].Process.Name
		}
		return out[i].Key() < out[j].Key()
	})
	m.lastNext = next
	return out, nil
}

// Diff compares the latest snapshot with the previous one and commits it.
// Call it right after Snapshot.
func (m *Monitor) Diff() (opened, closed []*Entry) {
	for k, e := range m.lastNext {
		if _, ok := m.prev[k]; !ok {
			opened = append(opened, e)
		}
	}
	for k, e := range m.prev {
		if _, ok := m.lastNext[k]; !ok {
			closed = append(closed, e)
		}
	}
	m.prev = m.lastNext
	return opened, closed
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// AppSummary aggregates entries per executable.
type AppSummary struct {
	Name        string `json:"name"`
	Path        string `json:"path,omitempty"`
	PIDs        []int  `json:"pids"`
	Outbound    int    `json:"outbound"`
	Inbound     int    `json:"inbound"`
	Listening   int    `json:"listening"`
	RemoteHosts int    `json:"remoteHosts"`
}

// GroupByApp builds per-application summaries.
func GroupByApp(entries []*Entry) []*AppSummary {
	byKey := map[string]*AppSummary{}
	remotes := map[string]map[string]struct{}{}
	pids := map[string]map[int]struct{}{}
	for _, e := range entries {
		k := e.Process.Path
		if k == "" {
			k = e.Process.Name + "#" + strconv.Itoa(e.Process.PID)
		}
		s, ok := byKey[k]
		if !ok {
			s = &AppSummary{Name: e.Process.Name, Path: e.Process.Path}
			byKey[k] = s
			remotes[k] = map[string]struct{}{}
			pids[k] = map[int]struct{}{}
		}
		pids[k][e.Process.PID] = struct{}{}
		switch e.Direction {
		case Outbound:
			s.Outbound++
		case Inbound:
			s.Inbound++
		case Listen:
			s.Listening++
		}
		if e.RemoteIP != "" {
			remotes[k][e.RemoteIP] = struct{}{}
		}
	}
	var out []*AppSummary
	for k, s := range byKey {
		s.RemoteHosts = len(remotes[k])
		for p := range pids[k] {
			s.PIDs = append(s.PIDs, p)
		}
		sort.Ints(s.PIDs)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].Outbound+out[i].Inbound, out[j].Outbound+out[j].Inbound
		if ti != tj {
			return ti > tj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Procs returns the monitor's process resolver so other components can share its cache.
func (m *Monitor) Procs() *ProcessResolver { return m.procs }
