//go:build windows

package monitor

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestServicesOf(t *testing.T) {
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		t.Skip(err)
	}
	windows.CloseServiceHandle(mgr)
	r := NewProcessResolver()
	found := 0
	snap, _ := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = 568
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if !strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "svchost.exe") {
			continue
		}
		if s := ServicesOf(int(e.ProcessID)); s != "" {
			found++
			if found <= 5 {
				p := r.Resolve(int(e.ProcessID))
				t.Logf("pid %d: %s (resolver: %q)", e.ProcessID, s, p.Service)
			}
		}
	}
	if found < 5 {
		t.Fatalf("only %d svchost processes mapped to services", found)
	}
	t.Logf("%d svchost processes mapped", found)
}
