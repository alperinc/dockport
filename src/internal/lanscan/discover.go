package lanscan

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// hint is what a device announced about itself. Announcements are only
// attributed to the address they came from.
type hint struct {
	services  map[string]bool
	host      string
	friendly  string
	model     string
	server    string
	locations []string // UPnP descriptions; a router often has several
}

type hints map[string]*hint

func (h hints) get(ip string) *hint {
	x := h[ip]
	if x == nil {
		x = &hint{services: map[string]bool{}}
		h[ip] = x
	}
	return x
}

func (x *hint) service(s string) {
	if s = clean(s, 80); s != "" && len(x.services) < 40 {
		x.services[s] = true
	}
}

var (
	ssdpAddr = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	mdnsAddr = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
)

var mdnsTypes = []string{
	"_services._dns-sd._udp", "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp",
	"_spotify-connect._tcp", "_sonos._tcp", "_companion-link._tcp", "_apple-mobdev2._tcp", "_hap._tcp", "_matter._tcp", "_hue._tcp",
	"_androidtvremote2._tcp", "_amzn-wplay._tcp", "_smb._tcp", "_ssh._tcp", "_http._tcp", "_workstation._tcp", "_device-info._tcp",
	"_axis-video._tcp", "_rtsp._tcp", "_shelly._tcp", "_miio._udp",
}

type control func(network, address string, c syscall.RawConn) error

// discover asks for SSDP and mDNS announcements and listens for d.
func discover(ctx context.Context, local netip.Addr, ctl control, d time.Duration) hints {
	type packet struct {
		from string
		data []byte
		mdns bool
	}
	ch := make(chan packet, 64)
	open := func(mdns bool, dst *net.UDPAddr, msgs [][]byte) bool {
		lc := net.ListenConfig{Control: ctl}
		pc, err := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(local, 0).String())
		if err != nil {
			return false
		}
		go func() {
			for i := 0; i < 2; i++ { // UDP: ask twice
				for _, m := range msgs {
					_, _ = pc.WriteTo(m, dst)
				}
				time.Sleep(700 * time.Millisecond)
			}
		}()
		go func() {
			defer pc.Close()
			_ = pc.SetReadDeadline(time.Now().Add(d))
			buf := make([]byte, 9000)
			for n := 0; n < 5000; n++ {
				l, from, err := pc.ReadFrom(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						break
					}
					if ctx.Err() != nil {
						break
					}
					continue // e.g. port unreachable from an earlier send
				}
				ip := from.(*net.UDPAddr).IP.String()
				select {
				case ch <- packet{ip, bytes.Clone(buf[:l]), mdns}:
				case <-ctx.Done():
				}
			}
			ch <- packet{}
		}()
		return true
	}
	search := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
	names := make([]string, len(mdnsTypes))
	for i, t := range mdnsTypes {
		names[i] = t + ".local."
	}
	running := 0
	if open(false, ssdpAddr, [][]byte{[]byte(search)}) {
		running++
	}
	if open(true, mdnsAddr, [][]byte{ptrQuery(names...)}) {
		running++
	}
	res := hints{}
	for running > 0 {
		p := <-ch
		switch {
		case p.from == "":
			running--
		case p.mdns:
			parseMDNS(p.data, p.from, res)
		default:
			parseSSDP(p.data, p.from, res)
		}
	}
	return res
}

func parseSSDP(b []byte, from string, res hints) {
	r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return
	}
	r.Body.Close()
	h := res.get(from)
	st := r.Header.Get("ST")
	if !strings.HasPrefix(st, "uuid:") {
		h.service(st)
	}
	if s := clean(r.Header.Get("Server"), 120); s != "" {
		h.server = s
	}
	if l := r.Header.Get("Location"); l != "" && len(l) < 300 && len(h.locations) < 4 && !slices.Contains(h.locations, l) {
		h.locations = append(h.locations, l)
	}
}

// ptrQuery builds one DNS query with a PTR question per name.
func ptrQuery(names ...string) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4450, RecursionDesired: true})
	b.EnableCompression()
	if b.StartQuestions() != nil {
		return nil
	}
	for _, n := range names {
		nm, err := dnsmessage.NewName(n)
		if err != nil {
			continue
		}
		_ = b.Question(dnsmessage.Question{Name: nm, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
	}
	m, _ := b.Finish()
	return m
}

// answers returns all resource records of a reply; malformed ones end the list.
func answers(b []byte) []dnsmessage.Resource {
	var p dnsmessage.Parser
	if h, err := p.Start(b); err != nil || !h.Response || p.SkipAllQuestions() != nil {
		return nil
	}
	var out []dnsmessage.Resource
	for _, next := range []func() (dnsmessage.Resource, error){p.Answer, p.Authority, p.Additional} {
		for len(out) < 500 {
			r, err := next()
			if err == dnsmessage.ErrSectionDone {
				break
			}
			if err != nil {
				return out
			}
			out = append(out, r)
		}
	}
	return out
}

// firstLabel is the host part of a name ("tv.local." -> "tv").
func firstLabel(s string) string {
	s, _, _ = strings.Cut(strings.TrimSuffix(s, "."), ".")
	return clean(s, 63)
}

func parseMDNS(b []byte, from string, res hints) {
	for _, r := range answers(b) {
		h := res.get(from)
		name := r.Header.Name.String()
		switch body := r.Body.(type) {
		case *dnsmessage.PTRResource:
			if strings.HasPrefix(name, "_services._dns-sd.") {
				h.service(strings.TrimSuffix(body.PTR.String(), ".local."))
			} else if strings.HasPrefix(name, "_") {
				h.service(strings.TrimSuffix(name, ".local."))
			}
		case *dnsmessage.AResource:
			if netip.AddrFrom4(body.A).String() == from && h.host == "" {
				h.host = firstLabel(name)
			}
		case *dnsmessage.TXTResource:
			for _, t := range body.TXT {
				k, v, _ := strings.Cut(t, "=")
				v = clean(v, 80)
				switch strings.ToLower(k) {
				case "fn":
					h.friendly = v
				case "md", "model", "ty", "am":
					if v != "" && h.model == "" {
						h.model = v
					}
				}
			}
		}
	}
}

// reverseName asks server for the name of ip and returns its host part. Used
// with the router and the device itself, so the question stays on the network.
func reverseName(ctx context.Context, server string, ip netip.Addr) string {
	b := ip.As4()
	q := ptrQuery(netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}).String() + ".in-addr.arpa.")
	r := askUDP(ctx, server, q, time.Second)
	for _, a := range answers(r) {
		if p, ok := a.Body.(*dnsmessage.PTRResource); ok {
			if n := firstLabel(p.PTR.String()); n != "" && n != firstLabel(ip.String()) {
				return n
			}
		}
	}
	return ""
}

// askUDP sends one datagram and returns the reply (nil if none).
func askUDP(ctx context.Context, addr string, q []byte, timeout time.Duration) []byte {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp4", addr)
	if err != nil {
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}
