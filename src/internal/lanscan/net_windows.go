package lanscan

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlp               = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlp.NewProc("IcmpCreateFile")
	procIcmpSendEcho    = iphlp.NewProc("IcmpSendEcho")
	procIcmpClose       = iphlp.NewProc("IcmpCloseHandle")
	procGetIPNetTable2  = iphlp.NewProc("GetIpNetTable2")
	procFreeMibTable    = iphlp.NewProc("FreeMibTable")
	procResolveIPNetEnt = iphlp.NewProc("SendARP")
)

func sockaddr4(a *syscall.RawSockaddrAny) (netip.Addr, bool) {
	if a == nil || a.Addr.Family != windows.AF_INET {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(a)).Addr), true
}

func formatMAC(b []byte) string {
	zero := true
	for _, x := range b {
		zero = zero && x == 0
	}
	if len(b) != 6 || zero {
		return ""
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

// Networks lists the private IPv4 networks this computer is attached to; the
// ones with a gateway (the real network, not virtual switches) come first.
func Networks() ([]Network, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(32 << 10)
	var buf []byte
	for i := 0; ; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || i > 3 {
			return nil, err
		}
	}
	var out []Network
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.IfType == windows.IF_TYPE_TUNNEL {
			continue
		}
		gw := ""
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := sockaddr4(g.Address.Sockaddr); ok && ip.IsPrivate() {
				gw = ip.String()
				break
			}
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := sockaddr4(u.Address.Sockaddr)
			if !ok || !ip.IsPrivate() || u.OnLinkPrefixLength > 30 {
				continue
			}
			bits := int(u.OnLinkPrefixLength)
			if bits < 20 {
				bits = 24 // too large to scan whole: offer the part around this computer
			}
			n := Network{Name: windows.UTF16PtrToString(a.FriendlyName), CIDR: netip.PrefixFrom(ip, bits).Masked().String(),
				IP: ip.String(), index: a.IfIndex}
			if a.PhysicalAddressLength == 6 {
				n.mac = formatMAC(a.PhysicalAddress[:6])
			}
			if gw != "" {
				n.Gateway = gw
				n.GatewayMAC = arpMAC(gw)
			}
			out = append(out, n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Gateway != "" && out[j].Gateway == "" })
	return out, nil
}

// arpMAC asks Windows for the MAC address of an on-link address.
func arpMAC(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return ""
	}
	b := a.As4()
	var mac [8]byte
	n := uint32(6)
	r, _, _ := procResolveIPNetEnt.Call(uintptr(binary.LittleEndian.Uint32(b[:])), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&n)))
	if r != 0 || n != 6 {
		return ""
	}
	return formatMAC(mac[:6])
}

// neighbour states (NL_NEIGHBOR_STATE)
const (
	nbProbe     = 2
	nbDelay     = 3
	nbStale     = 4
	nbReachable = 5
)

type neighbour struct {
	mac   string
	state uint32
}

type ipnetRow2 struct { // MIB_IPNET_ROW2
	addr    [28]byte // SOCKADDR_INET
	ifIndex uint32
	luid    uint64
	phys    [32]byte
	physLen uint32
	state   uint32
	flags   uint32
	reach   uint32
}

// neighbours reads the IPv4 neighbour (ARP) table.
func neighbours() map[string]neighbour {
	var tab unsafe.Pointer
	if r, _, _ := procGetIPNetTable2.Call(windows.AF_INET, uintptr(unsafe.Pointer(&tab))); r != 0 || tab == nil {
		return nil
	}
	defer procFreeMibTable.Call(uintptr(tab))
	n := *(*uint32)(tab)
	if n > 1<<16 {
		return nil
	}
	out := make(map[string]neighbour, n)
	for _, r := range unsafe.Slice((*ipnetRow2)(unsafe.Add(tab, 8)), n) {
		if r.physLen != 6 {
			continue
		}
		if mac := formatMAC(r.phys[:6]); mac != "" {
			ip := netip.AddrFrom4([4]byte(r.addr[4:8])).String()
			if old, ok := out[ip]; !ok || r.state > old.state {
				out[ip] = neighbour{mac: mac, state: r.state}
			}
		}
	}
	return out
}

// pinger sends ICMP echo requests; no administrator rights needed. Not safe for concurrent use.
type pinger struct{ h uintptr }

func newPinger() (*pinger, error) {
	h, _, err := procIcmpCreateFile.Call()
	if h == 0 || h == uintptr(windows.InvalidHandle) {
		return nil, err
	}
	return &pinger{h}, nil
}

func (p *pinger) close() { procIcmpClose.Call(p.h) }

func (p *pinger) alive(a netip.Addr, timeoutMs uint32) bool {
	b := a.As4()
	data := []byte("dockport")
	reply := make([]byte, 256)
	n, _, _ := procIcmpSendEcho.Call(p.h, uintptr(binary.LittleEndian.Uint32(b[:])), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeoutMs))
	// ICMP_ECHO_REPLY: Address, Status. "Unreachable" answers come from another host with a non-zero status.
	return n > 0 && binary.LittleEndian.Uint32(reply[4:]) == 0 && [4]byte(reply[:4]) == b
}

// multicastFrom makes multicast leave through the interface that owns ip.
func multicastFrom(ip netip.Addr) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInet4Addr(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_MULTICAST_IF, ip.As4())
		})
		if err != nil {
			return err
		}
		return serr
	}
}
