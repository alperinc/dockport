package firewall

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct {
		r  Rule
		ok bool
	}{
		{Rule{Kind: "ip", Target: "203.0.113.7"}, true},
		{Rule{Kind: "ip", Target: "203.0.113.9/24"}, true},
		{Rule{Kind: "ip", Target: "127.0.0.1"}, false},
		{Rule{Kind: "ip", Target: "::1"}, false},
		{Rule{Kind: "ip", Target: "0.0.0.0/0"}, false},
		{Rule{Kind: "ip", Target: "0.0.0.0/1"}, false}, // contains 127.0.0.1
		{Rule{Kind: "ip", Target: "128.0.0.0/1"}, true},
		{Rule{Kind: "domain", Target: "*.Example.COM."}, true},
		{Rule{Kind: "domain", Target: "bad domain"}, false},
		{Rule{Kind: "app", Target: `C:\Windows\System32\curl.exe`}, true},
		{Rule{Kind: "app", Target: `C:\Windows\System32\svchost.exe`}, false},
		{Rule{Kind: "app", Target: `C:\Windows\System32\curl.exe`, Action: "lan-only"}, true},
		{Rule{Kind: "ip", Target: "203.0.113.7", Action: "lan-only"}, false},
		{Rule{Kind: "app", Target: `C:\Windows\System32\curl.exe`}, false}, // self
		{Rule{Kind: "app", Target: `relative.exe`}, false},
	}
	for i, c := range cases {
		self := ""
		if i == 13 {
			self = `C:\Windows\System32\curl.exe`
		}
		r := c.r
		err := Normalize(&r, self)
		if (err == nil) != c.ok {
			t.Errorf("%d %+v: err=%v", i, c.r, err)
		}
	}
	r := Rule{Kind: "ip", Target: "203.0.113.9/24"}
	_ = Normalize(&r, "")
	if r.Target != "203.0.113.0/24" {
		t.Errorf("masked target %s", r.Target)
	}
}
