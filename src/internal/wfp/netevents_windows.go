//go:build windows

package wfp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procFwpmNetEventSubscribe0   = fwpuclnt.NewProc("FwpmNetEventSubscribe0")
	procFwpmNetEventUnsubscribe0 = fwpuclnt.NewProc("FwpmNetEventUnsubscribe0")
	procFwpmEngineGetOption0     = fwpuclnt.NewProc("FwpmEngineGetOption0")
)

// Offsets of FWPM_NET_EVENT1 / FWPM_NET_EVENT_HEADER1 (x64), measured with
// offsetof() against the Windows 10.0.26100 SDK headers.
const (
	neFlags       = 8
	neIPVersion   = 12
	neIPProtocol  = 16
	neLocalAddr   = 20
	neRemoteAddr  = 36
	neLocalPort   = 52
	neRemotePort  = 54
	neAppIDSize   = 64
	neAppIDData   = 72
	neType        = 144
	neUnion       = 152
	neTypeDrop    = 3 // FWPM_NET_EVENT_TYPE_CLASSIFY_DROP
	flagProto     = 0x1
	flagLocalAddr = 0x2
	flagRemote    = 0x4
	flagLPort     = 0x8
	flagRPort     = 0x10
	flagAppID     = 0x20
	flagIPVersion = 0x100

	optionCollectNetEvents = 0 // FWPM_ENGINE_COLLECT_NET_EVENTS
)

type netEventSubscription0 struct {
	EnumTemplate uintptr
	Flags        uint32
	SessionKey   windows.GUID
}

// Drop is a connection attempt that a WFP filter blocked.
type Drop struct {
	Time     time.Time
	FilterID uint64
	AppID    string // NT device path, lower case (e.g. \device\harddiskvolume3\...\app.exe); "" for kernel traffic
	Protocol uint8
	Local    netip.AddrPort
	Remote   netip.AddrPort
}

var (
	subMu    sync.Mutex
	subs     = map[uintptr]func(Drop){}
	subNext  uintptr
	callback = syscall.NewCallback(netEventCallback)
)

func netEventCallback(ctx uintptr, ev *[160]byte) uintptr {
	subMu.Lock()
	fn := subs[ctx]
	subMu.Unlock()
	if fn == nil || ev == nil {
		return 0
	}
	b := ev[:]
	if binary.LittleEndian.Uint32(b[neType:]) != neTypeDrop {
		return 0
	}
	drop := *(**uint64)(unsafe.Pointer(&b[neUnion]))
	if drop == nil {
		return 0
	}
	d := Drop{Time: time.Now(), FilterID: *drop}
	flags := binary.LittleEndian.Uint32(b[neFlags:])
	if flags&flagProto != 0 {
		d.Protocol = b[neIPProtocol]
	}
	v6 := flags&flagIPVersion != 0 && binary.LittleEndian.Uint32(b[neIPVersion:]) == 1
	addr := func(off int) netip.Addr {
		if v6 {
			return netip.AddrFrom16([16]byte(b[off : off+16]))
		}
		v := binary.LittleEndian.Uint32(b[off:]) // host byte order
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	var lp, rp uint16
	if flags&flagLPort != 0 {
		lp = binary.LittleEndian.Uint16(b[neLocalPort:])
	}
	if flags&flagRPort != 0 {
		rp = binary.LittleEndian.Uint16(b[neRemotePort:])
	}
	if flags&flagLocalAddr != 0 {
		d.Local = netip.AddrPortFrom(addr(neLocalAddr), lp)
	}
	if flags&flagRemote != 0 {
		d.Remote = netip.AddrPortFrom(addr(neRemoteAddr), rp)
	}
	if flags&flagAppID != 0 {
		n := binary.LittleEndian.Uint32(b[neAppIDSize:])
		p := *(**uint16)(unsafe.Pointer(&b[neAppIDData]))
		if p != nil && n >= 2 && n < 4096 {
			d.AppID = strings.ToLower(windows.UTF16ToString(unsafe.Slice(p, n/2)))
		}
	}
	fn(d)
	return 0
}

// SubscribeDrops delivers every classify-drop event of the system (all
// providers; callers filter by FilterID). fn runs on a WFP worker thread and
// must not block. The returned function unsubscribes.
func (e *Engine) SubscribeDrops(fn func(Drop)) (func(), error) {
	subMu.Lock()
	subNext++
	id := subNext
	subs[id] = fn
	subMu.Unlock()
	var h windows.Handle
	s := netEventSubscription0{}
	r, _, _ := procFwpmNetEventSubscribe0.Call(uintptr(e.h), uintptr(unsafe.Pointer(&s)), callback, id, uintptr(unsafe.Pointer(&h)))
	if err := hr(r, "FwpmNetEventSubscribe0"); err != nil {
		subMu.Lock()
		delete(subs, id)
		subMu.Unlock()
		return nil, err
	}
	eh := e.h
	return func() {
		procFwpmNetEventUnsubscribe0.Call(uintptr(eh), uintptr(h))
		subMu.Lock()
		delete(subs, id)
		subMu.Unlock()
	}, nil
}

// CollectingNetEvents reports the system-wide FWPM_ENGINE_COLLECT_NET_EVENTS
// option (Windows default: on). Dockport reads it but never changes it.
func (e *Engine) CollectingNetEvents() (bool, error) {
	var v *value0
	r, _, _ := procFwpmEngineGetOption0.Call(uintptr(e.h), optionCollectNetEvents, uintptr(unsafe.Pointer(&v)))
	if err := hr(r, "FwpmEngineGetOption0"); err != nil {
		return false, err
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&v)))
	if v == nil {
		return false, errors.New("boş seçenek")
	}
	return uint32(v.Value) != 0, nil
}

// DevicePaths maps NT device prefixes (\device\harddiskvolume3) to drive
// letters (C:), lower case, for translating WFP application IDs.
func DevicePaths() map[string]string {
	out := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		d := string(c) + ":"
		p, _ := windows.UTF16PtrFromString(d)
		n, err := windows.QueryDosDevice(p, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		out[strings.ToLower(windows.UTF16ToString(buf[:n]))] = d
	}
	return out
}

// DOSPath turns a WFP application ID into a regular path ("" if unknown).
func DOSPath(appID string, devices map[string]string) string {
	for dev, drive := range devices {
		if strings.HasPrefix(appID, dev+`\`) {
			return drive + appID[len(dev):]
		}
	}
	return ""
}
