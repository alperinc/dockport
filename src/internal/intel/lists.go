// Package intel provides offline IP (country / ASN) and domain-list
// knowledge. Everything is local: databases ship with the installer and are
// optionally refreshed from their public download URLs (see sources.go).
package intel

import (
	"bufio"
	"bytes"
	"io"
	"sort"
	"strings"
)

// Category bits of domain lists.
const (
	CatAds uint8 = 1 << iota
	CatTelemetry
	CatMalware
	CatPhishing
)

// CategoryNames maps bits to stable API names.
var CategoryNames = []struct {
	Bit  uint8
	Name string
}{{CatAds, "ads"}, {CatTelemetry, "telemetry"}, {CatMalware, "malware"}, {CatPhishing, "phishing"}}

// Names returns the API names of a category mask.
func Names(mask uint8) []string {
	var out []string
	for _, c := range CategoryNames {
		if mask&c.Bit != 0 {
			out = append(out, c.Name)
		}
	}
	return out
}

// DomainSet is a compact, immutable set of domains with category bits.
// All names live in one byte slice, sorted, addressed by offsets: ~200k
// domains cost about 6 MB instead of ~20 MB for a Go map.
type DomainSet struct {
	data []byte
	off  []uint32 // start of entry i; entry ends at off[i+1] (or len(data))
	cat  []uint8
	exc  map[string]uint8 // allow-list exceptions (@@||x^), small
}

// Len returns the number of entries.
func (s *DomainSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.off)
}

func (s *DomainSet) at(i int) []byte {
	end := len(s.data)
	if i+1 < len(s.off) {
		end = int(s.off[i+1])
	}
	return s.data[s.off[i]:end]
}

func (s *DomainSet) exact(name string) (uint8, bool) {
	n := []byte(name)
	i := sort.Search(len(s.off), func(i int) bool { return bytes.Compare(s.at(i), n) >= 0 })
	if i < len(s.off) && bytes.Equal(s.at(i), n) {
		return s.cat[i], true
	}
	return 0, false
}

// Lookup returns the categories for a name, matching the name itself and every
// parent domain (a list entry covers its subdomains). An allow-list exception
// at the same or a more specific level cancels the categories it names.
func (s *DomainSet) Lookup(name string) uint8 {
	if s == nil || len(s.off) == 0 {
		return 0
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	var mask, allowed uint8
	for n := name; n != ""; {
		if a, ok := s.exc[n]; ok {
			allowed |= a
		}
		if c, ok := s.exact(n); ok {
			mask |= c &^ allowed
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return mask
}

// builder accumulates entries from several lists.
type builder struct {
	m   map[string]uint8
	exc map[string]uint8
}

func newBuilder() *builder { return &builder{m: map[string]uint8{}, exc: map[string]uint8{}} }

func validDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") || strings.HasSuffix(d, ".") || strings.HasPrefix(d, ".") {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

var hostsSinks = map[string]bool{"0.0.0.0": true, "127.0.0.1": true, "::": true, "::1": true, "0": true}

// skipNames are hosts-file housekeeping entries, never real list entries.
var skipNames = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true, "0.0.0.0": true}

// Add parses one list (hosts, adblock-style "||domain^" or plain domains) and
// returns the number of accepted entries.
func (b *builder) Add(r io.Reader, cat uint8) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
			continue
		}
		if i := strings.IndexByte(line, '#'); i > 0 {
			line = strings.TrimSpace(line[:i])
		}
		exception := false
		switch {
		case strings.HasPrefix(line, "@@||"):
			exception, line = true, line[4:]
			fallthrough
		case strings.HasPrefix(line, "||"):
			line = strings.TrimPrefix(line, "||")
			end := strings.IndexByte(line, '^')
			if end < 0 || strings.ContainsAny(line[:end], "*/|") {
				continue // wildcards / paths are not DNS-level entries
			}
			rest := line[end+1:]
			if rest != "" && rest != "$important" {
				continue // modifiers ($denyallow, $client, ...) change semantics
			}
			line = line[:end]
		default:
			f := strings.Fields(line)
			if len(f) >= 2 && hostsSinks[f[0]] {
				line = f[1]
			} else if len(f) == 1 {
				line = f[0]
			} else {
				continue
			}
		}
		d := strings.ToLower(strings.TrimSuffix(line, "."))
		if skipNames[d] || !validDomain(d) {
			continue
		}
		if exception {
			b.exc[d] |= cat
		} else {
			b.m[d] |= cat
		}
		n++
	}
	return n, sc.Err()
}

func (b *builder) Build() *DomainSet {
	keys := make([]string, 0, len(b.m))
	size := 0
	for k := range b.m {
		keys = append(keys, k)
		size += len(k)
	}
	sort.Strings(keys)
	s := &DomainSet{data: make([]byte, 0, size), off: make([]uint32, len(keys)), cat: make([]uint8, len(keys)), exc: b.exc}
	for i, k := range keys {
		s.off[i] = uint32(len(s.data))
		s.data = append(s.data, k...)
		s.cat[i] = b.m[k]
	}
	return s
}
