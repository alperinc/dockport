package lanscan

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
)

// oui.txt.gz maps MAC prefixes (6, 7 or 9 hex digits) to vendors: "PREFIX\tName"
// per line, built from the public IEEE MA-L, MA-M and MA-S registries.
//
//go:embed oui.txt.gz
var ouiGz []byte

func macHex(mac string) string {
	return strings.ToUpper(strings.NewReplacer(":", "", "-", "").Replace(mac))
}

// randomMAC reports a locally administered address: it has no registered vendor.
func randomMAC(mac string) bool {
	h := macHex(mac)
	return len(h) == 12 && strings.ContainsRune("26AE37BF", rune(h[1]))
}

// lookupVendors resolves many addresses in one pass over the compressed list,
// so the 53,000 entries never have to stay in memory. Longest prefix wins.
func lookupVendors(macs []string) map[string]string {
	want := map[string][]string{} // prefix -> macs
	for _, m := range macs {
		if h := macHex(m); len(h) == 12 && !randomMAC(m) {
			for _, n := range []int{6, 7, 9} {
				want[h[:n]] = append(want[h[:n]], m)
			}
		}
	}
	out, length := map[string]string{}, map[string]int{}
	if len(want) == 0 {
		return out
	}
	zr, err := gzip.NewReader(bytes.NewReader(ouiGz))
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		p, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			continue
		}
		for _, m := range want[p] {
			if len(p) > length[m] {
				out[m], length[m] = strings.TrimSpace(name), len(p)
			}
		}
	}
	return out
}
