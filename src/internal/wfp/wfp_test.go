//go:build windows

package wfp

import (
	"strings"
	"testing"
	"unicode/utf16"
)

// The init() guard panics on wrong struct sizes; reaching this test means they match.
func TestLayoutAndAppID(t *testing.T) {
	id, err := AppID(`C:\Windows\System32\curl.exe`)
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(id)/2)
	for i := range u {
		u[i] = uint16(id[2*i]) | uint16(id[2*i+1])<<8
	}
	s := strings.TrimRight(string(utf16.Decode(u)), "\x00")
	t.Logf("AppID: %s", s)
	if !strings.HasSuffix(strings.ToLower(s), `\windows\system32\curl.exe`) || !strings.HasPrefix(s, `\device\`) {
		t.Fatalf("beklenmeyen AppID %q", s)
	}
}
