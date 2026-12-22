//go:build windows

package wfp

import (
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestDropEvent needs administrator rights and network access: it blocks a
// private copy of curl.exe, runs it and waits for the matching drop event.
func TestDropEvent(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("yönetici değil")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "curl-askprobe.exe")
	src, _ := os.Open(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	dst, _ := os.Create(exe)
	io.Copy(dst, src)
	src.Close()
	dst.Close()

	e, err := Open("Dockport test", windows.GUID{Data1: 0x1234abcd, Data2: 1, Data3: 2, Data4: [8]byte{3, 4, 5, 6, 7, 8, 9, 10}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	on, err := e.CollectingNetEvents()
	t.Logf("collect net events: %v %v", on, err)
	app, err := AppID(exe)
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint64
	for _, l := range []windows.GUID{LayerALEAuthConnectV4, LayerALEAuthConnectV6} {
		id, err := e.Add(Spec{Name: "Dockport test drop", Layer: l, Weight: 1, AppID: app})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	for _, p := range []string{"127.0.0.0/8", "::1/128"} {
		pp := netip.MustParsePrefix(p)
		l := LayerALEAuthConnectV4
		if pp.Addr().Is6() {
			l = LayerALEAuthConnectV6
		}
		if _, err := e.Add(Spec{Name: "Dockport test loopback", Layer: l, Permit: true, Weight: 4, Remote: &pp}); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan Drop, 16)
	stop, err := e.SubscribeDrops(func(d Drop) {
		for _, id := range ids {
			if d.FilterID == id {
				select {
				case got <- d:
				default:
				}
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	out, err := exec.Command(exe, "-s", "-o", "NUL", "--max-time", "5", "https://github.com/").CombinedOutput()
	t.Logf("curl: %v %s", err, out)
	select {
	case d := <-got:
		devs := DevicePaths()
		p := DOSPath(d.AppID, devs)
		t.Logf("drop: filter=%d proto=%d %s -> %s app=%s dos=%s", d.FilterID, d.Protocol, d.Local, d.Remote, d.AppID, p)
		if !strings.EqualFold(p, exe) {
			t.Fatalf("path %q != %q", p, exe)
		}
		if !d.Remote.IsValid() || d.Remote.Port() != 443 {
			t.Fatalf("remote %v", d.Remote)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("drop event not received")
	}
}
