//go:build windows

package etw

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	tdh                    = windows.NewLazySystemDLL("tdh.dll")
	procTdhGetPropertySize = tdh.NewProc("TdhGetPropertySize")
	procTdhGetProperty     = tdh.NewProc("TdhGetProperty")
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procQueryDosDeviceW    = kernel32.NewProc("QueryDosDeviceW")
)

// KernelProcessGUID is Microsoft-Windows-Kernel-Process.
var KernelProcessGUID = windows.GUID{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B, Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}

// Kernel-Process event IDs.
const (
	ProcessStart uint16 = 1
	ProcessStop  uint16 = 2
)

type propertyDataDescriptor struct {
	PropertyName uint64
	ArrayIndex   uint32
	Reserved     uint32
}

// Property reads a named property of the event via TDH. Slower than offset
// parsing, so only used for low-volume events whose layout varies by version.
func Property(r *EventRecord, name string) ([]byte, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	d := propertyDataDescriptor{PropertyName: uint64(uintptr(unsafe.Pointer(n))), ArrayIndex: 0xFFFFFFFF}
	var size uint32
	ret, _, _ := procTdhGetPropertySize.Call(uintptr(unsafe.Pointer(r)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(unsafe.Pointer(&size)))
	if ret != 0 {
		return nil, fmt.Errorf("TdhGetPropertySize(%s): %w", name, windows.Errno(ret))
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	ret, _, _ = procTdhGetProperty.Call(uintptr(unsafe.Pointer(r)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(size), uintptr(unsafe.Pointer(&buf[0])))
	if ret != 0 {
		return nil, fmt.Errorf("TdhGetProperty(%s): %w", name, windows.Errno(ret))
	}
	return buf, nil
}

// ProcessStartEvent is a parsed Kernel-Process start event.
type ProcessStartEvent struct {
	PID       int
	ImagePath string // DOS path (C:\...) when it could be converted
}

// ParseProcessStart parses Kernel-Process event 1 (all versions).
func ParseProcessStart(r *EventRecord) (*ProcessStartEvent, error) {
	pidb, err := Property(r, "ProcessID")
	if err != nil || len(pidb) < 4 {
		return nil, fmt.Errorf("ProcessID: %v", err)
	}
	img, err := Property(r, "ImageName")
	if err != nil {
		return nil, err
	}
	u := make([]uint16, len(img)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(img[2*i:])
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return &ProcessStartEvent{PID: int(binary.LittleEndian.Uint32(pidb)), ImagePath: DevicePathToDOS(string(utf16.Decode(u)))}, nil
}

var devMap map[string]string // \Device\HarddiskVolume3 -> C:

func loadDevMap() map[string]string {
	m := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		d, _ := windows.UTF16PtrFromString(drive)
		n, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			continue
		}
		m[strings.ToLower(windows.UTF16ToString(buf[:n]))] = drive
	}
	return m
}

// DevicePathToDOS converts \Device\HarddiskVolumeN\x to C:\x.
func DevicePathToDOS(p string) string {
	if !strings.HasPrefix(p, `\Device\`) {
		return p
	}
	if devMap == nil {
		devMap = loadDevMap()
	}
	rest := p[len(`\Device\`):]
	i := strings.IndexByte(rest, '\\')
	if i < 0 {
		return p
	}
	if drive, ok := devMap[strings.ToLower(`\Device\`+rest[:i])]; ok {
		return drive + rest[i:]
	}
	return p
}
