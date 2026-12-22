//go:build windows

package etw

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Provider GUIDs.
var (
	// Microsoft-Windows-DNS-Client (same provider Portmaster's dnsmonitor uses).
	DNSClientGUID = windows.GUID{Data1: 0x1C95126E, Data2: 0x7EEA, Data3: 0x49A9, Data4: [8]byte{0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D}}
	// Microsoft-Windows-Kernel-Network.
	KernelNetworkGUID = windows.GUID{Data1: 0x7DD42A49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}}
)

// DNS-Client event 3008: "DNS query completed".
const DNSQueryCompleted uint16 = 3008

// Kernel-Network event IDs.
const (
	TCP4Send, TCP4Recv, TCP4Connect, TCP4Disconnect, TCP4Accept uint16 = 10, 11, 12, 13, 15
	TCP6Send, TCP6Recv, TCP6Connect, TCP6Disconnect, TCP6Accept uint16 = 26, 27, 28, 29, 31
	UDP4Send, UDP4Recv, UDP6Send, UDP6Recv                      uint16 = 42, 43, 58, 59
)

// Time converts the event timestamp (FILETIME with ClientContext=2).
func (r *EventRecord) Time() time.Time {
	ft := windows.Filetime{LowDateTime: uint32(r.EventHeader.TimeStamp), HighDateTime: uint32(r.EventHeader.TimeStamp >> 32)}
	return time.Unix(0, ft.Nanoseconds())
}

// DNSEvent is a completed DNS query.
type DNSEvent struct {
	Time    time.Time
	PID     int
	Name    string
	Type    uint32
	Status  uint32
	Results string
	IPs     []netip.Addr
	CNAMEs  []string
}

var errShort = errors.New("etw: short event data")

func readUTF16Z(b []byte) (string, []byte, error) {
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			u := make([]uint16, i/2)
			for j := range u {
				u[j] = binary.LittleEndian.Uint16(b[2*j:])
			}
			return string(utf16.Decode(u)), b[i+2:], nil
		}
	}
	return "", nil, errShort
}

// ParseDNS parses a DNS-Client 3008 event.
// Template: QueryName(wstr) QueryType(u32) QueryOptions(u64) QueryStatus(u32) QueryResults(wstr)
func ParseDNS(r *EventRecord) (*DNSEvent, error) {
	b := r.Data()
	name, b, err := readUTF16Z(b)
	if err != nil {
		return nil, err
	}
	if len(b) < 16 {
		return nil, errShort
	}
	ev := &DNSEvent{
		Time:   r.Time(),
		PID:    int(r.EventHeader.ProcessID),
		Name:   strings.TrimSuffix(strings.ToLower(name), "."),
		Type:   binary.LittleEndian.Uint32(b[0:]),
		Status: binary.LittleEndian.Uint32(b[12:]),
	}
	ev.Results, _, _ = readUTF16Z(b[16:])
	ev.IPs, ev.CNAMEs = ParseDNSResults(ev.Results)
	return ev, nil
}

// ParseDNSResults parses the QueryResults string, e.g.
// "type:  5 edge.example.net;::ffff:93.184.215.14;2606:2800::1;".
func ParseDNSResults(s string) (ips []netip.Addr, cnames []string) {
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "type:") {
			f := strings.Fields(part)
			if len(f) >= 3 {
				cnames = append(cnames, strings.TrimSuffix(strings.ToLower(f[len(f)-1]), "."))
			}
			continue
		}
		if a, err := netip.ParseAddr(part); err == nil {
			ips = append(ips, a.Unmap())
		}
	}
	return
}

// NetKind classifies Kernel-Network events.
type NetKind uint8

const (
	NetSend NetKind = iota + 1
	NetRecv
	NetConnect
	NetAccept
	NetDisconnect
)

// NetEvent is a parsed Kernel-Network TCP/UDP event.
type NetEvent struct {
	Time   time.Time
	PID    int
	Proto  string // tcp | udp
	Kind   NetKind
	Size   uint32
	Local  netip.AddrPort
	Remote netip.AddrPort
}

// ParseNet parses a Kernel-Network event.
// Template (v4): PID(u32) size(u32) daddr(4) saddr(4) dport(u16 BE) sport(u16 BE) ...
// Template (v6): PID(u32) size(u32) daddr(16) saddr(16) dport(u16 BE) sport(u16 BE) ...
// For TCP events and UDP sends daddr/dport is the remote endpoint; for UDP
// receives (43/59) the fields are swapped (verified with real traffic).
func ParseNet(r *EventRecord) (*NetEvent, bool) {
	id := r.EventHeader.EventDescriptor.ID
	ev := &NetEvent{Time: r.Time()}
	v6 := false
	switch id {
	case TCP4Send, TCP4Recv, TCP4Connect, TCP4Disconnect, TCP4Accept:
		ev.Proto = "tcp"
	case TCP6Send, TCP6Recv, TCP6Connect, TCP6Disconnect, TCP6Accept:
		ev.Proto, v6 = "tcp", true
	case UDP4Send, UDP4Recv:
		ev.Proto = "udp"
	case UDP6Send, UDP6Recv:
		ev.Proto, v6 = "udp", true
	default:
		return nil, false
	}
	switch id {
	case TCP4Send, TCP6Send, UDP4Send, UDP6Send:
		ev.Kind = NetSend
	case TCP4Recv, TCP6Recv, UDP4Recv, UDP6Recv:
		ev.Kind = NetRecv
	case TCP4Connect, TCP6Connect:
		ev.Kind = NetConnect
	case TCP4Accept, TCP6Accept:
		ev.Kind = NetAccept
	case TCP4Disconnect, TCP6Disconnect:
		ev.Kind = NetDisconnect
	}

	b := r.Data()
	alen := 4
	if v6 {
		alen = 16
	}
	if len(b) < 8+2*alen+4 {
		return nil, false
	}
	ev.PID = int(binary.LittleEndian.Uint32(b[0:]))
	ev.Size = binary.LittleEndian.Uint32(b[4:])
	daddr, _ := netip.AddrFromSlice(b[8 : 8+alen])
	saddr, _ := netip.AddrFromSlice(b[8+alen : 8+2*alen])
	off := 8 + 2*alen
	dport := binary.BigEndian.Uint16(b[off:])
	sport := binary.BigEndian.Uint16(b[off+2:])
	ev.Remote = netip.AddrPortFrom(daddr.Unmap(), dport)
	ev.Local = netip.AddrPortFrom(saddr.Unmap(), sport)
	if id == UDP4Recv || id == UDP6Recv {
		ev.Local, ev.Remote = ev.Remote, ev.Local
	}
	return ev, true
}
