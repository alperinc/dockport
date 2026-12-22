//go:build windows

// Package wfp is a small cgo-free binding to the Windows Filtering Platform
// management API (fwpuclnt.dll). Dockport only uses user-mode filters in a
// DYNAMIC session: every object it adds is removed by Windows automatically
// when the session's engine handle closes (service stop, crash, uninstall),
// so a block can never outlive Dockport. No kernel driver is involved.
package wfp

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt                      = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0           = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0     = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0    = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0     = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmSubLayerAdd0          = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0            = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteByID0     = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterGetByID0        = fwpuclnt.NewProc("FwpmFilterGetById0")
	procFwpmGetAppIDFromFileName0 = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0           = fwpuclnt.NewProc("FwpmFreeMemory0")
)

// Values verified against the Windows 10.0.26100 SDK headers (fwpmu.h, fwptypes.h).
var (
	LayerALEAuthConnectV4    = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	LayerALEAuthConnectV6    = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	LayerALEAuthRecvAcceptV4 = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	LayerALEAuthRecvAcceptV6 = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}

	conditionALEAppID       = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	conditionIPRemoteAddess = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
)

const (
	rpcCAuthnWinNT       = 10
	sessionFlagDynamic   = 0x1
	fwpUint8             = 1
	fwpUint32            = 3
	fwpByteArray16       = 11
	fwpByteBlob          = 12
	fwpV4AddrMask        = 0x100
	fwpV6AddrMask        = 0x101
	fwpMatchEqual        = 0
	actionBlock          = 0x1 | 0x1000
	actionPermit         = 0x2 | 0x1000
	errFilterNotFound    = 0x80320003 // FWP_E_FILTER_NOT_FOUND
	errAlreadyExistsWFP  = 0x80320009 // FWP_E_ALREADY_EXISTS
)

type displayData struct {
	Name        *uint16
	Description *uint16
}

type session0 struct {
	SessionKey           windows.GUID
	DisplayData          displayData
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessID            uint32
	SID                  *windows.SID
	Username             *uint16
	KernelMode           int32
}

type byteBlob struct {
	Size uint32
	Data *byte
}

type subLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  displayData
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData byteBlob
	Weight       uint16
}

type value0 struct {
	Type  uint32
	Value uintptr
}

type filterCondition0 struct {
	FieldKey  windows.GUID
	MatchType uint32
	Value     value0
}

type action0 struct {
	Type uint32
	GUID windows.GUID // filterType / calloutKey union
}

type filter0 struct {
	FilterKey           windows.GUID
	DisplayData         displayData
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        byteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              value0
	NumFilterConditions uint32
	FilterCondition     *filterCondition0
	Action              action0
	ProviderContextKey  [2]uint64 // union { UINT64 rawContext; GUID providerContextKey }
	Reserved            *windows.GUID
	FilterID            uint64
	EffectiveWeight     value0
}

type v4AddrMask struct {
	Addr uint32 // host byte order
	Mask uint32
}

type v6AddrMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

func init() {
	// Guard against layout mistakes: sizes from the SDK (x64).
	if unsafe.Sizeof(filter0{}) != 200 || unsafe.Sizeof(subLayer0{}) != 72 || unsafe.Sizeof(session0{}) != 72 || unsafe.Sizeof(filterCondition0{}) != 40 {
		panic(fmt.Sprintf("wfp: unexpected struct sizes filter=%d sublayer=%d session=%d cond=%d",
			unsafe.Sizeof(filter0{}), unsafe.Sizeof(subLayer0{}), unsafe.Sizeof(session0{}), unsafe.Sizeof(filterCondition0{})))
	}
}

func hr(r uintptr, what string) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("%s: 0x%08x", what, uint32(r))
}

// Engine is an open dynamic WFP session.
type Engine struct {
	h        windows.Handle
	subLayer windows.GUID
}

// Open opens a dynamic session and creates Dockport's sublayer.
func Open(name string, subLayer windows.GUID) (*Engine, error) {
	n, _ := windows.UTF16PtrFromString(name)
	s := session0{DisplayData: displayData{Name: n}, Flags: sessionFlagDynamic}
	var h windows.Handle
	r, _, _ := procFwpmEngineOpen0.Call(0, rpcCAuthnWinNT, 0, uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(&h)))
	if err := hr(r, "FwpmEngineOpen0"); err != nil {
		if uint32(r) == uint32(windows.ERROR_ACCESS_DENIED) {
			return nil, errors.New("WFP: erişim reddedildi (yönetici yetkisi gerekli)")
		}
		return nil, err
	}
	e := &Engine{h: h, subLayer: subLayer}
	sl := subLayer0{SubLayerKey: subLayer, DisplayData: displayData{Name: n}, Weight: 0x8000}
	r, _, _ = procFwpmSubLayerAdd0.Call(uintptr(h), uintptr(unsafe.Pointer(&sl)), 0)
	if r != 0 && uint32(r) != errAlreadyExistsWFP {
		e.Close()
		return nil, hr(r, "FwpmSubLayerAdd0")
	}
	return e, nil
}

// Close closes the session; Windows deletes all its dynamic objects.
func (e *Engine) Close() error {
	r, _, _ := procFwpmEngineClose0.Call(uintptr(e.h))
	return hr(r, "FwpmEngineClose0")
}

// Begin starts a transaction.
func (e *Engine) Begin() error {
	r, _, _ := procFwpmTransactionBegin0.Call(uintptr(e.h), 0)
	return hr(r, "FwpmTransactionBegin0")
}

// Commit commits the transaction.
func (e *Engine) Commit() error {
	r, _, _ := procFwpmTransactionCommit0.Call(uintptr(e.h))
	return hr(r, "FwpmTransactionCommit0")
}

// Abort aborts the transaction.
func (e *Engine) Abort() {
	procFwpmTransactionAbort0.Call(uintptr(e.h))
}

// AppID returns the WFP application identifier for an executable path.
// The returned blob is owned by Go memory.
func AppID(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *byteBlob
	r, _, _ := procFwpmGetAppIDFromFileName0.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob)))
	if err := hr(r, "FwpmGetAppIdFromFileName0("+path+")"); err != nil {
		return nil, err
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&blob)))
	return append([]byte(nil), unsafe.Slice(blob.Data, blob.Size)...), nil
}

// Spec describes one filter.
type Spec struct {
	Name   string
	Layer  windows.GUID
	Permit bool  // false = block
	Weight uint8 // 0-15, higher is evaluated first within the sublayer
	AppID  []byte
	Remote *netip.Prefix // must match the layer's address family
}

// Add adds a filter and returns its runtime ID.
func (e *Engine) Add(s Spec) (uint64, error) {
	name, _ := windows.UTF16PtrFromString(s.Name)
	var conds []filterCondition0
	var keep []any
	if s.AppID != nil {
		b := &byteBlob{Size: uint32(len(s.AppID)), Data: &s.AppID[0]}
		keep = append(keep, b)
		conds = append(conds, filterCondition0{FieldKey: conditionALEAppID, MatchType: fwpMatchEqual,
			Value: value0{Type: fwpByteBlob, Value: uintptr(unsafe.Pointer(b))}})
	}
	if s.Remote != nil {
		p := s.Remote.Masked()
		if p.Addr().Is4() {
			a := p.Addr().As4()
			m := &v4AddrMask{Addr: uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])}
			if p.Bits() > 0 {
				m.Mask = ^uint32(0) << (32 - p.Bits())
			}
			keep = append(keep, m)
			conds = append(conds, filterCondition0{FieldKey: conditionIPRemoteAddess, MatchType: fwpMatchEqual,
				Value: value0{Type: fwpV4AddrMask, Value: uintptr(unsafe.Pointer(m))}})
		} else {
			m := &v6AddrMask{Addr: p.Addr().As16(), PrefixLength: uint8(p.Bits())}
			keep = append(keep, m)
			conds = append(conds, filterCondition0{FieldKey: conditionIPRemoteAddess, MatchType: fwpMatchEqual,
				Value: value0{Type: fwpV6AddrMask, Value: uintptr(unsafe.Pointer(m))}})
		}
	}
	f := filter0{
		DisplayData: displayData{Name: name},
		LayerKey:    s.Layer,
		SubLayerKey: e.subLayer,
		Weight:      value0{Type: fwpUint8, Value: uintptr(s.Weight)},
		Action:      action0{Type: actionBlock},
	}
	if s.Permit {
		f.Action.Type = actionPermit
	}
	if len(conds) > 0 {
		f.NumFilterConditions = uint32(len(conds))
		f.FilterCondition = &conds[0]
	}
	var id uint64
	r, _, _ := procFwpmFilterAdd0.Call(uintptr(e.h), uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(conds)
	runtime.KeepAlive(keep)
	runtime.KeepAlive(s.AppID)
	if err := hr(r, "FwpmFilterAdd0"); err != nil {
		return 0, err
	}
	return id, nil
}

// Delete removes a filter by ID (missing filters are ignored).
func (e *Engine) Delete(id uint64) error {
	r, _, _ := procFwpmFilterDeleteByID0.Call(uintptr(e.h), uintptr(id))
	if r != 0 && uint32(r) != errFilterNotFound {
		return hr(r, "FwpmFilterDeleteById0")
	}
	return nil
}

// Exists asks the engine whether a filter with this ID is installed.
func (e *Engine) Exists(id uint64) bool {
	var f *filter0
	r, _, _ := procFwpmFilterGetByID0.Call(uintptr(e.h), uintptr(id), uintptr(unsafe.Pointer(&f)))
	if r != 0 {
		return false
	}
	procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&f)))
	return true
}
