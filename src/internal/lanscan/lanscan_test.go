package lanscan

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestParseRange(t *testing.T) {
	for _, s := range []string{"192.168.1.0/24", "10.0.0.0/20", "172.24.208.1/20", "192.168.1.5"} {
		if _, err := ParseRange(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"8.8.8.0/24", "0.0.0.0/0", "10.0.0.0/8", "192.0.0.0/8", "127.0.0.1", "fe80::/64", "", "abc", "172.32.0.0/24", "192.168.1.0/24;x"} {
		if _, err := ParseRange(s); err == nil {
			t.Errorf("%q must be rejected", s)
		}
	}
	p, _ := ParseRange("192.168.1.77/24")
	if h := hosts(p); len(h) != 254 || h[0].String() != "192.168.1.1" || h[253].String() != "192.168.1.254" {
		t.Errorf("hosts: %d", len(h))
	}
	p, _ = ParseRange("10.0.0.0/20")
	if len(hosts(p)) != MaxHosts {
		t.Errorf("max hosts %d", len(hosts(p)))
	}
}

func TestVendorsLongestPrefix(t *testing.T) {
	// first entries of the list, and a random (locally administered) address
	v := lookupVendors([]string{"28:6F:B9:00:00:01", "78:46:5F:00:00:01", "DA:A1:19:00:00:01"})
	if !strings.Contains(v["28:6F:B9:00:00:01"], "Nokia") || !strings.Contains(v["78:46:5F:00:00:01"], "Fiberhome") || len(v) != 2 {
		t.Errorf("%v", v)
	}
	if !randomMAC("DA:A1:19:00:00:01") || randomMAC("28:6F:B9:00:00:01") || randomMAC("") {
		t.Error("randomMAC")
	}
}

func TestDeviceURLOnlyItself(t *testing.T) {
	if _, ok := deviceURL("http://192.168.1.5:49152/desc.xml", "192.168.1.5"); !ok {
		t.Error("own address must be accepted")
	}
	for _, u := range []string{"http://192.168.1.6/x", "http://example.com/", "https://192.168.1.5/", "file:///c:/x", "http://192.168.1.5@example.com/", "http://u:p@192.168.1.5/", "", "http://127.0.0.1:47811/api"} {
		if _, ok := deviceURL(u, "192.168.1.5"); ok {
			t.Errorf("%q must be rejected", u)
		}
	}
}

func TestNoRedirectsFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }))
	defer s.Close()
	if _, _, err := fetch(context.Background(), s.URL, 1000); err != nil || hit {
		t.Errorf("err=%v followed=%v", err, hit)
	}
}

func TestSNMP(t *testing.T) {
	// a real agent answers over UDP; this one checks the query and echoes a GetResponse
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 500)
		n, a, err := pc.ReadFrom(b)
		if err != nil || string(b[:n]) != string(snmpQuery) {
			return
		}
		oid := []byte{6, 8, 0x2B, 6, 1, 2, 1, 1, 1, 0}
		pc.WriteTo(tlv(0x30, []byte{2, 1, 0}, tlv(4, []byte("public")), tlv(0xA2, []byte{2, 1, 1, 2, 1, 0, 2, 1, 0}, tlv(0x30, tlv(0x30, oid, tlv(4, []byte("RouterOS CRS326")))))), a)
	}()
	if s := parseSNMP(askUDP(context.Background(), pc.LocalAddr().String(), snmpQuery, 2e9)); s != "RouterOS CRS326" {
		t.Errorf("%q", s)
	}
}

func TestNBSTAT(t *testing.T) {
	b := make([]byte, 56)
	b[7] = 1
	b = append(b, 2)
	b = append(b, "WORKGROUP      \x00\x84\x00"...)
	b = append(b, "MASAUSTU       \x00\x04\x00"...)
	if s := parseNBSTAT(b); s != "MASAUSTU" {
		t.Errorf("%q", s)
	}
	if len(nbstatQuery) != 50 {
		t.Errorf("query %d", len(nbstatQuery))
	}
}

func TestMDNS(t *testing.T) {
	n := dnsmessage.MustNewName
	h := func(name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: n(name), Type: typ, Class: dnsmessage.ClassINET}
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: []dnsmessage.Resource{
		{Header: h("_googlecast._tcp.local.", dnsmessage.TypePTR), Body: &dnsmessage.PTRResource{PTR: n("x._googlecast._tcp.local.")}},
		{Header: h("x._googlecast._tcp.local.", dnsmessage.TypeTXT), Body: &dnsmessage.TXTResource{TXT: []string{"fn=Salon TV\u202e", "md=Chromecast"}}},
		{Header: h("salon.local.", dnsmessage.TypeA), Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 9}}},
		{Header: h("baska.local.", dnsmessage.TypeA), Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 10}}},
	}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	r := hints{}
	parseMDNS(b, "192.168.1.9", r)
	x := r["192.168.1.9"]
	if x == nil || len(r) != 1 || x.host != "salon" || x.friendly != "Salon TV" || x.model != "Chromecast" || !x.services["_googlecast._tcp"] {
		t.Errorf("%+v", x)
	}
	d := Device{Services: []string{"_googlecast._tcp"}}
	if classify(&d) != "tv" {
		t.Errorf("type %q", classify(&d))
	}
}

func FuzzParsers(f *testing.F) {
	f.Add(snmpQuery)
	f.Add(nbstatQuery)
	f.Add(ptrQuery("a.local."))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseSNMP(b)
		parseNBSTAT(b)
		parseMDNS(b, "192.168.1.1", hints{})
		parseSSDP(b, "192.168.1.1", hints{})
	})
}

func TestClassify(t *testing.T) {
	for want, d := range map[string]Device{
		"router": {Gateway: true, Ports: []int{80}}, "computer": {Ports: []int{135, 445}}, "printer": {Ports: []int{80, 9100}},
		"phone": {RandomMAC: true}, "ios": {RandomMAC: true, Ports: []int{49152, 62078}}, "network": {SNMP: "Cisco IOS switch"}, "": {},
	} {
		if g := classify(&d); g != want {
			t.Errorf("want %q got %q", want, g)
		}
	}
}
