//go:build windows

package monitor

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// ProcessInfo describes the process owning a socket.
type ProcessInfo struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
	// Access is false when the process could not be opened (e.g. protected
	// system processes while running without admin rights).
	Access bool `json:"access"`
	// Service lists the Windows services hosted by this process (svchost.exe).
	Service string `json:"service,omitempty"`
}

type procCacheEntry struct {
	info      ProcessInfo
	startTime windows.Filetime
}

// ProcessResolver resolves PIDs to executables. Entries are keyed by PID and
// validated by process creation time to survive PID reuse.
type ProcessResolver struct {
	mu    sync.Mutex
	cache map[int]procCacheEntry
	// learned holds executables reported by Kernel-Process start events, so
	// short-lived processes can be named after they exited.
	learned map[int]learnedEntry
}

type learnedEntry struct {
	info     ProcessInfo
	exitedAt time.Time
}

func NewProcessResolver() *ProcessResolver {
	return &ProcessResolver{cache: make(map[int]procCacheEntry), learned: make(map[int]learnedEntry)}
}

func (r *ProcessResolver) Resolve(pid int) ProcessInfo {
	switch pid {
	case 0:
		return ProcessInfo{PID: 0, Name: "System Idle / TIME_WAIT", Access: true}
	case 4:
		return ProcessInfo{PID: 4, Name: "System", Access: true}
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		r.mu.Lock()
		e, ok := r.cache[pid]
		r.mu.Unlock()
		if ok {
			return e.info
		}
		if l, ok := r.fromLearned(pid); ok {
			return l
		}
		if s := ServicesOf(pid); s != "" {
			return ProcessInfo{PID: pid, Name: "(servis)", Service: s}
		}
		return ProcessInfo{PID: pid, Name: "(erişim yok)", Access: false}
	}
	defer windows.CloseHandle(h)

	var creation, exit, kernel, user windows.Filetime
	_ = windows.GetProcessTimes(h, &creation, &exit, &kernel, &user)

	r.mu.Lock()
	e, ok := r.cache[pid]
	r.mu.Unlock()
	if ok && e.startTime == creation {
		return e.info
	}

	info := ProcessInfo{PID: pid, Access: true}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil {
		info.Path = windows.UTF16ToString(buf[:size])
		info.Name = filepath.Base(info.Path)
		if strings.EqualFold(info.Name, "svchost.exe") {
			info.Service = ServicesOf(pid)
		}
	} else if l, ok := r.fromLearned(pid); ok {
		return l
	} else {
		info.Name = "(bilinmiyor)"
	}

	r.mu.Lock()
	r.cache[pid] = procCacheEntry{info: info, startTime: creation}
	r.mu.Unlock()
	return info
}

// prune removes cache entries for PIDs that are not in alive.
func (r *ProcessResolver) Prune(alive map[int]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for pid := range r.cache {
		if _, ok := alive[pid]; !ok {
			delete(r.cache, pid)
		}
	}
}

func (r *ProcessResolver) fromLearned(pid int) (ProcessInfo, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.learned[pid]
	return l.info, ok
}

// Learn records the executable of a newly started process (from ETW).
func (r *ProcessResolver) Learn(pid int, path string) {
	info := ProcessInfo{PID: pid, Path: path, Name: filepath.Base(path), Access: true}
	r.mu.Lock()
	r.learned[pid] = learnedEntry{info: info}
	delete(r.cache, pid) // PID was reused by a new process
	r.mu.Unlock()
}

// Exited marks a process as stopped; its learned entry is kept briefly so
// late events can still be attributed.
func (r *ProcessResolver) Exited(pid int, at time.Time) {
	r.mu.Lock()
	if l, ok := r.learned[pid]; ok {
		l.exitedAt = at
		r.learned[pid] = l
	}
	r.mu.Unlock()
}

// PruneLearned drops learned entries of processes that exited before cutoff.
func (r *ProcessResolver) PruneLearned(cutoff time.Time) {
	r.mu.Lock()
	for pid, l := range r.learned {
		if !l.exitedAt.IsZero() && l.exitedAt.Before(cutoff) {
			delete(r.learned, pid)
		}
	}
	r.mu.Unlock()
}
