// Package lanscan finds the devices on the local network: which addresses
// answer, their MAC address and vendor, names they announce, open TCP ports and
// a guess of the device type.
//
// It runs with normal user rights and only when asked. Every packet goes to a
// private address (or a link-local multicast group); nothing is sent to the
// internet. Data received from devices is untrusted: sizes and times are
// bounded and only values that a device reports about itself are used.
package lanscan

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Device is one address that answered during a scan.
type Device struct {
	IP        string   `json:"ip"`
	MAC       string   `json:"mac,omitempty"`
	RandomMAC bool     `json:"randomMac,omitempty"` // locally administered address (typical for phones)
	Vendor    string   `json:"vendor,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	Type      string   `json:"type,omitempty"` // guess, see classify
	Ports     []int    `json:"ports,omitempty"`
	Services  []string `json:"services,omitempty"` // announced through mDNS / SSDP
	Gateway   bool     `json:"gateway,omitempty"`
	Self      bool     `json:"self,omitempty"`

	Friendly     string `json:"friendly,omitempty"` // UPnP friendlyName
	Model        string `json:"model,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	HTTPServer   string `json:"httpServer,omitempty"`
	HTTPTitle    string `json:"httpTitle,omitempty"`
	TLSName      string `json:"tlsName,omitempty"`
	SSH          string `json:"ssh,omitempty"`
	NetBIOS      string `json:"netbios,omitempty"`
	SNMP         string `json:"snmp,omitempty"`

	upnpType  string
	locations []string
}

// Network is an IPv4 network this computer is attached to.
type Network struct {
	Name       string `json:"name"`
	CIDR       string `json:"cidr"`
	IP         string `json:"ip"`
	Gateway    string `json:"gateway,omitempty"`
	GatewayMAC string `json:"gatewayMac,omitempty"`
	mac        string
	index      uint32
}

// Result is a finished (or running) scan.
type Result struct {
	CIDR    string   `json:"cidr"`
	Devices []Device `json:"devices"`
}

// MaxHosts bounds one scan (a /20).
const MaxHosts = 4094

// ErrRange is returned for ranges that must not be scanned.
var ErrRange = errors.New("yalnızca özel (yerel) IPv4 aralıkları taranabilir, örnek: 192.168.1.0/24")

var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"),
}

// ParseRange validates a CIDR or single address: private IPv4 only, at most MaxHosts hosts.
func ParseRange(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		s += "/32"
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, ErrRange
	}
	p = p.Masked()
	for _, q := range private {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			if p.Bits() < 20 {
				return netip.Prefix{}, fmt.Errorf("aralık çok geniş (/%d); en fazla /20 taranabilir", p.Bits())
			}
			return p, nil
		}
	}
	return netip.Prefix{}, ErrRange
}

// hosts lists the usable addresses of p (without network and broadcast address).
func hosts(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		out = append(out, a)
	}
	if p.Bits() < 31 {
		out = out[1 : len(out)-1]
	}
	return out
}

// tcpPorts are the TCP services worth telling devices apart by.
var tcpPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548, 554, 587, 631, 873, 902,
	993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2222, 3000, 3128, 3306, 3389, 5000, 5001, 5060, 5222, 5357,
	5432, 5555, 5900, 5985, 6379, 7000, 7443, 8000, 8006, 8008, 8009, 8080, 8081, 8086, 8088, 8123, 8443, 8554, 8888, 9000,
	9090, 9100, 9200, 9443, 10000, 11211, 27017, 32400, 49152, 62078,
}

func (d *Device) has(ports ...int) bool {
	for _, p := range ports {
		for _, o := range d.Ports {
			if o == p {
				return true
			}
		}
	}
	return false
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// classify guesses the device type from what the device said about itself,
// then from its open ports, then from the vendor. "" means unknown.
func classify(d *Device) string {
	svc := strings.ToLower(strings.Join(d.Services, " ") + " " + d.upnpType)
	text := strings.ToLower(strings.Join([]string{d.Friendly, d.Model, d.Manufacturer, d.HTTPServer, d.HTTPTitle, d.TLSName, d.SSH, d.SNMP}, " "))
	vendor := strings.ToLower(d.Vendor)
	host := strings.ToLower(d.Hostname + " " + d.NetBIOS)

	switch {
	case d.Self:
		return "computer"
	case d.Gateway, strings.Contains(svc, "internetgatewaydevice"):
		return "router"
	// announced roles
	case containsAny(svc, "_ipp.", "_ipps.", "_printer.", "_pdl-datastream.", "device:printer"), d.has(9100, 515):
		return "printer"
	case containsAny(text, "diskstation", "synology", "qnap", "truenas", "freenas", "unraid", "openmediavault"), containsAny(vendor, "synology", "qnap"):
		return "nas"
	case containsAny(svc, "_axis-video.", "_rtsp."), d.has(554, 8554), containsAny(text, "ip camera", "network camera", "netcam", "nvr"),
		containsAny(vendor, "hikvision", "dahua", "axis communications", "hanwha", "reolink", "uniview", "vivotek"):
		return "camera"
	case containsAny(svc, "_sonos.", "_spotify-connect.") && !containsAny(svc, "_androidtvremote"), containsAny(vendor, "sonos"):
		return "speaker"
	case containsAny(svc, "_androidtvremote", "_googlecast.", "dial-multiscreen", "mediarenderer", "_amzn-wplay."),
		containsAny(text, "chromecast", "roku", "bravia", "webos", "tizen", "smart tv", "apple tv", "android tv"),
		containsAny(vendor, "vizio", "hisense", "vestel", "skyworth", "tcl ", "guangzhou shiyuan", "cvte", "seewo", "maxhub"):
		return "tv"
	case containsAny(svc, "_apple-mobdev"), d.has(62078), containsAny(host, "iphone", "ipad"): // 62078: iOS device sync service
		return "ios"
	case containsAny(host, "android", "galaxy", "redmi", "pixel"):
		return "phone"
	case containsAny(svc, "_hap.", "_matter.", "_hue.", "_miio.", "_shelly."), containsAny(vendor, "espressif", "tuya", "shelly", "broadlink", "itead", "signify", "philips lighting"):
		return "iot"
	case d.has(8006, 902), containsAny(text, "proxmox", "esxi", "vmware"):
		return "server"
	case d.has(5060), containsAny(vendor, "yealink", "grandstream", "polycom"):
		return "voip"
	case containsAny(vendor, "nintendo", "sony interactive"):
		return "console"
	case containsAny(vendor, "mikrotik", "ubiquiti", "tp-link", "netgear", "zyxel", "aruba", "cisco", "juniper", "fortinet", "ruijie", "tenda", "d-link", "cambium", "keenetic"),
		containsAny(strings.ToLower(d.SNMP), "switch", "routeros", "access point"):
		return "network"
	// operating systems
	case d.has(3389, 135, 5985, 5357), d.has(445) && d.has(139), containsAny(text, "microsoft-iis", "microsoft-httpapi", "windows"):
		return "computer"
	case containsAny(svc, "_companion-link.", "_airplay.", "_raop."), containsAny(vendor, "apple"):
		if d.has(22, 445, 548, 5900) || containsAny(host, "mac") {
			return "computer"
		}
		return "apple"
	case containsAny(vendor, "raspberry"):
		return "server"
	case d.has(22, 80, 443, 3306, 5432, 6379, 27017, 9200) && len(d.Ports) >= 2:
		return "server"
	case containsAny(vendor, "samsung", "xiaomi", "huawei", "oneplus", "oppo", "vivo mobile", "motorola mobility", "hmd global"):
		return "phone"
	case containsAny(vendor, "intel corp", "micro-star", "asustek", "giga-byte", "dell", "lenovo", "liteon", "azurewave", "wistron", "compal", "quanta", "pegatron", "asrock", "hewlett", "hp inc"):
		return "computer"
	case d.RandomMAC && len(d.Ports) == 0:
		return "phone"
	}
	return ""
}

func sortDevices(ds []Device) {
	sort.Slice(ds, func(i, j int) bool {
		a, _ := netip.ParseAddr(ds[i].IP)
		b, _ := netip.ParseAddr(ds[j].IP)
		return a.Less(b)
	})
}

// clean makes text received from a device safe to show: one line, printable, bounded.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		if r < 32 || r == 0x7f || r == 0xfffd || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}
