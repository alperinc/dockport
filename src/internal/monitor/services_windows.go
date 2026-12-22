//go:build windows

package monitor

import (
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows runs most services inside svchost.exe; since Windows 10 1703 nearly
// every service has its own host process. The service control manager tells
// which services a host PID runs, so connections of svchost can be named by
// service (e.g. "BITS", "wuauserv") instead of one anonymous "svchost.exe".

var (
	svcMu    sync.Mutex
	svcByPID map[uint32][]string
	svcAt    time.Time
)

// ServicesOf returns the short names of the services running in pid
// ("" when none), comma separated.
func ServicesOf(pid int) string {
	svcMu.Lock()
	defer svcMu.Unlock()
	names, ok := svcByPID[uint32(pid)]
	if !ok && time.Since(svcAt) > 2*time.Second {
		refreshServicesLocked()
		names = svcByPID[uint32(pid)]
	}
	return strings.Join(names, ", ")
}

func refreshServicesLocked() {
	svcAt = time.Now()
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(mgr)
	buf := make([]byte, 64*1024)
	for {
		var need, n, resume uint32
		err = windows.EnumServicesStatusEx(mgr, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32, windows.SERVICE_ACTIVE,
			&buf[0], uint32(len(buf)), &need, &n, &resume, nil)
		if err == windows.ERROR_MORE_DATA && need > uint32(len(buf)) && need < 16<<20 {
			buf = make([]byte, need+4096)
			continue
		}
		if err != nil {
			return
		}
		m := map[uint32][]string{}
		for _, s := range unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), n) {
			if pid := s.ServiceStatusProcess.ProcessId; pid != 0 {
				m[pid] = append(m[pid], windows.UTF16PtrToString(s.ServiceName))
			}
		}
		for _, v := range m {
			sort.Strings(v)
		}
		svcByPID = m
		return
	}
}
