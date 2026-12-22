package lanscan

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/xml"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// dialOpen reports whether a TCP port accepts connections.
func dialOpen(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// lanClient talks to one device only: no proxy, no redirects, any certificate
// (devices use self-signed ones; nothing secret is sent).
func lanClient() *http.Client {
	return &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
			DialContext:     (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetch(ctx context.Context, u string, max int64) (http.Header, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "dockport-lanscan")
	r, err := lanClient().Do(req)
	if err != nil {
		return nil, "", err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, max))
	return r.Header, string(b), nil
}

var titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func probeHTTP(ctx context.Context, d *Device, scheme string, port int) {
	h, body, err := fetch(ctx, scheme+"://"+net.JoinHostPort(d.IP, strconv.Itoa(port))+"/", 64<<10)
	if err != nil {
		return
	}
	if s := clean(h.Get("Server"), 120); s != "" {
		d.HTTPServer = s
	}
	if m := titleRE.FindStringSubmatch(body); m != nil {
		d.HTTPTitle = clean(html.UnescapeString(m[1]), 120)
	}
}

func probeTLS(ctx context.Context, d *Device, port int) {
	dl := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	c, err := dl.DialContext(ctx, "tcp4", net.JoinHostPort(d.IP, strconv.Itoa(port)))
	if err != nil {
		return
	}
	defer c.Close()
	if cs := c.(*tls.Conn).ConnectionState().PeerCertificates; len(cs) > 0 {
		d.TLSName = clean(cs[0].Subject.CommonName, 120)
		if d.TLSName == "" && len(cs[0].DNSNames) > 0 {
			d.TLSName = clean(cs[0].DNSNames[0], 120)
		}
	}
}

func probeSSH(ctx context.Context, d *Device, port int) {
	dl := net.Dialer{Timeout: 2 * time.Second}
	c, err := dl.DialContext(ctx, "tcp4", net.JoinHostPort(d.IP, strconv.Itoa(port)))
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _ := c.Read(buf)
	if l, _, _ := strings.Cut(string(buf[:n]), "\n"); strings.HasPrefix(l, "SSH-") {
		d.SSH = clean(l, 100)
	}
}

// deviceURL accepts a UPnP description address only if it points to the device
// that announced it. Otherwise any device could make this computer send
// requests to other hosts.
func deviceURL(loc, ip string) (string, bool) {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Hostname() != ip {
		return "", false
	}
	return u.String(), true
}

func probeUPnP(ctx context.Context, d *Device) {
	for _, l := range d.locations {
		if u, ok := deviceURL(l, d.IP); ok {
			readUPnP(ctx, d, u)
		}
	}
}

func readUPnP(ctx context.Context, d *Device, u string) {
	_, body, err := fetch(ctx, u, 256<<10)
	if err != nil {
		return
	}
	var x struct {
		Device struct {
			DeviceType   string `xml:"deviceType"`
			FriendlyName string `xml:"friendlyName"`
			Manufacturer string `xml:"manufacturer"`
			ModelName    string `xml:"modelName"`
		} `xml:"device"`
	}
	dec := xml.NewDecoder(strings.NewReader(body))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if dec.Decode(&x) != nil {
		return
	}
	if strings.Contains(x.Device.DeviceType, "WFADevice") { // Wi-Fi setup helper; its names are generic
		return
	}
	set := func(dst *string, v string) {
		if v = clean(v, 100); v != "" {
			*dst = v
		}
	}
	set(&d.Friendly, x.Device.FriendlyName)
	set(&d.Model, x.Device.ModelName)
	set(&d.Manufacturer, x.Device.Manufacturer)
	d.upnpType = clean(x.Device.DeviceType, 120)
}

// nbstatQuery is a NetBIOS node status request for the wildcard name "*".
var nbstatQuery = append(append([]byte{0x44, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}, "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"...), 0, 0, 0x21, 0, 1)

// parseNBSTAT returns the workstation name of a node status reply.
func parseNBSTAT(b []byte) string {
	// header(12) + name(34) + type, class, ttl, rdlength(10) = 56; then the name count
	const off = 56
	if len(b) <= off || binary.BigEndian.Uint16(b[6:]) == 0 {
		return ""
	}
	n := int(b[off])
	for i, p := 0, off+1; i < n && p+18 <= len(b); i, p = i+1, p+18 {
		group := binary.BigEndian.Uint16(b[p+16:])&0x8000 != 0
		if b[p+15] == 0 && !group {
			return clean(string(b[p:p+15]), 15)
		}
	}
	return ""
}

func tlv(tag byte, parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	return append([]byte{tag, byte(len(c))}, c...) // always < 128 bytes here
}

// snmpQuery reads sysDescr.0 with SNMPv1 and the default read-only community.
var snmpQuery = tlv(0x30, []byte{2, 1, 0}, tlv(4, []byte("public")), tlv(0xA0, []byte{2, 1, 1, 2, 1, 0, 2, 1, 0},
	tlv(0x30, tlv(0x30, []byte{6, 8, 0x2B, 6, 1, 2, 1, 1, 1, 0, 5, 0}))))

// berNext splits off the first BER element.
func berNext(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return
	}
	tag, l, p := b[0], int(b[1]), 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 3 || len(b) < 2+n {
			return
		}
		for l = 0; n > 0; n-- {
			l = l<<8 | int(b[p])
			p++
		}
	}
	if len(b) < p+l {
		return
	}
	return tag, b[p : p+l], b[p+l:], true
}

// parseSNMP returns the string value of a GetResponse.
func parseSNMP(b []byte) string {
	_, msg, _, ok := berNext(b)
	if !ok {
		return ""
	}
	_, _, msg, _ = berNext(msg) // version
	_, _, msg, _ = berNext(msg) // community
	tag, pdu, _, ok := berNext(msg)
	if !ok || tag != 0xA2 {
		return ""
	}
	for i := 0; i < 3; i++ { // request id, error status, error index
		_, _, pdu, _ = berNext(pdu)
	}
	_, list, _, _ := berNext(pdu)
	_, bind, _, _ := berNext(list)
	_, _, val, _ := berNext(bind) // skip the OID
	tag, s, _, ok := berNext(val)
	if !ok || tag != 4 {
		return ""
	}
	return clean(string(s), 160)
}

func (d *Device) firstOpen(ports ...int) int {
	for _, p := range ports {
		if d.has(p) {
			return p
		}
	}
	return 0
}

func (d *Device) addr() netip.Addr { a, _ := netip.ParseAddr(d.IP); return a }
