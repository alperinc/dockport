//go:build windows

// Package etw is a minimal, cgo-free real-time ETW consumer.
//
// Portmaster consumes the DNS-Client provider through a C++ helper DLL
// (windows_core_dll). Dockport talks to advapi32 directly so no extra native
// binary has to be built, signed and shipped.
package etw

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32           = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW    = advapi32.NewProc("StartTraceW")
	procControlTraceW  = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2 = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi32.NewProc("OpenTraceW")
	procProcessTrace   = advapi32.NewProc("ProcessTrace")
	procCloseTrace     = advapi32.NewProc("CloseTrace")
)

const (
	wnodeFlagTracedGUID          = 0x00020000
	eventTraceRealTimeMode       = 0x00000100
	eventTraceControlStop        = 1
	eventControlCodeEnable       = 1
	processTraceModeRealTime     = 0x00000100
	processTraceModeEventRecord  = 0x10000000
	eventFilterTypeEventID       = 0x80000200
	enableTraceParametersVersion = 2
	invalidProcessTraceHandle    = ^uint64(0)

	errAlreadyExists   = windows.ERROR_ALREADY_EXISTS
	errWMIInstNotFound = windows.Errno(4201) // ERROR_WMI_INSTANCE_NOT_FOUND
	errCancelled       = windows.ERROR_CANCELLED
)

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      windows.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Version        uint32
	ThreadID       uint32
	ProcessID      uint32
	TimeStamp      int64
	GUID           windows.GUID
	ProcessorTime  uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate windows.Systemtime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate windows.Systemtime
	DaylightBias int32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    windows.GUID
	LoggerName         *uint16
	LogFileName        *uint16
	TimeZone           timeZoneInformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

// EventDescriptor mirrors EVENT_DESCRIPTOR.
type EventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

// EventHeader mirrors EVENT_HEADER.
type EventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadID        uint32
	ProcessID       uint32
	TimeStamp       int64 // FILETIME (100ns since 1601) with default ClientContext
	ProviderID      windows.GUID
	EventDescriptor EventDescriptor
	ProcessorTime   uint64
	ActivityID      windows.GUID
}

// EventRecord mirrors EVENT_RECORD.
type EventRecord struct {
	EventHeader       EventHeader
	ProcessorNumber   uint8
	Alignment         uint8
	LoggerID          uint16
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

// Data returns the event's user data. The slice is only valid inside the callback.
func (r *EventRecord) Data() []byte {
	if r.UserData == 0 || r.UserDataLength == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&r.UserData))), int(r.UserDataLength)) // ETW-owned memory
}

type enableTraceParameters struct {
	Version          uint32
	EnableProperty   uint32
	ControlFlags     uint32
	SourceID         windows.GUID
	EnableFilterDesc *eventFilterDescriptor
	FilterDescCount  uint32
}

type eventFilterDescriptor struct {
	Ptr  uint64
	Size uint32
	Type uint32
}

// Provider selects an ETW provider and, optionally, only some of its event IDs.
type Provider struct {
	GUID     windows.GUID
	Level    uint8
	Keywords uint64
	EventIDs []uint16
}

// Session is a real-time trace session.
type Session struct {
	name    []uint16
	handle  uint64
	props   []byte
	trace   uint64
	cb      func(*EventRecord)
	stopped sync.Once
}

// global callback registry: windows.NewCallback has a hard limit on the number
// of callbacks, so one trampoline dispatches to the session by its context.
var (
	sessionsMu     sync.RWMutex
	sessions       = map[uintptr]*Session{}
	nextID         uintptr
	trampolineOnce sync.Once
	trampoline     uintptr
)

func dispatch(rec *EventRecord) uintptr {
	sessionsMu.RLock()
	s := sessions[rec.UserContext]
	sessionsMu.RUnlock()
	if s != nil {
		s.cb(rec)
	}
	return 0
}

// Stop stops a session by name (e.g. a leftover from a crashed instance).
func Stop(name string) error {
	n, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	props := newProps(n)
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(&n[0])), uintptr(unsafe.Pointer(&props[0])), eventTraceControlStop)
	if r != 0 && windows.Errno(r) != errWMIInstNotFound {
		return windows.Errno(r)
	}
	return nil
}

func newProps(name []uint16) []byte {
	size := int(unsafe.Sizeof(eventTraceProperties{})) + len(name)*2 + 2*1024
	buf := make([]byte, size)
	p := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(size)
	p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	return buf
}

// NewSession creates and starts a real-time session, replacing any leftover
// session with the same name, and enables the given providers.
func NewSession(name string, sessionGUID windows.GUID, providers []Provider, cb func(*EventRecord)) (*Session, error) {
	n, err := windows.UTF16FromString(name)
	if err != nil {
		return nil, err
	}
	s := &Session{name: n, cb: cb}
	s.props = newProps(n)
	p := (*eventTraceProperties)(unsafe.Pointer(&s.props[0]))
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.ClientContext = 2 // system time -> FILETIME timestamps
	p.Wnode.GUID = sessionGUID
	p.LogFileMode = eventTraceRealTimeMode
	p.BufferSize = 64 // KB
	p.MinimumBuffers = 4
	p.MaximumBuffers = 32
	p.FlushTimer = 1 // seconds

	r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(&n[0])), uintptr(unsafe.Pointer(&s.props[0])))
	if windows.Errno(r) == errAlreadyExists {
		_ = Stop(name)
		s.props = newProps(n)
		p = (*eventTraceProperties)(unsafe.Pointer(&s.props[0]))
		p.Wnode.Flags = wnodeFlagTracedGUID
		p.Wnode.ClientContext = 2
		p.Wnode.GUID = sessionGUID
		p.LogFileMode = eventTraceRealTimeMode
		p.BufferSize, p.MinimumBuffers, p.MaximumBuffers, p.FlushTimer = 64, 4, 32, 1
		r, _, _ = procStartTraceW.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(&n[0])), uintptr(unsafe.Pointer(&s.props[0])))
	}
	if r != 0 {
		if windows.Errno(r) == windows.ERROR_ACCESS_DENIED {
			return nil, fmt.Errorf("StartTrace: erişim reddedildi (yönetici yetkisi gerekli)")
		}
		return nil, fmt.Errorf("StartTrace: %w", windows.Errno(r))
	}

	for _, pr := range providers {
		if err := s.enable(pr); err != nil {
			_ = s.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Session) enable(pr Provider) error {
	guid := pr.GUID
	var params *enableTraceParameters
	var filterBuf []byte
	if len(pr.EventIDs) > 0 {
		// EVENT_FILTER_EVENT_ID { BOOLEAN FilterIn; UCHAR Reserved; USHORT Count; USHORT Events[] }
		filterBuf = make([]byte, 4+2*len(pr.EventIDs))
		filterBuf[0] = 1
		*(*uint16)(unsafe.Pointer(&filterBuf[2])) = uint16(len(pr.EventIDs))
		for i, id := range pr.EventIDs {
			*(*uint16)(unsafe.Pointer(&filterBuf[4+2*i])) = id
		}
		desc := &eventFilterDescriptor{Ptr: uint64(uintptr(unsafe.Pointer(&filterBuf[0]))), Size: uint32(len(filterBuf)), Type: eventFilterTypeEventID}
		params = &enableTraceParameters{Version: enableTraceParametersVersion, EnableFilterDesc: desc, FilterDescCount: 1}
	}
	r, _, _ := procEnableTraceEx2.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&guid)), eventControlCodeEnable,
		uintptr(pr.Level), uintptr(pr.Keywords), 0, 0, uintptr(unsafe.Pointer(params)))
	runtime.KeepAlive(filterBuf)
	runtime.KeepAlive(params)
	if r != 0 {
		return fmt.Errorf("EnableTraceEx2(%s): %w", guid.String(), windows.Errno(r))
	}
	return nil
}

// Run consumes events until Close is called. It blocks.
func (s *Session) Run() error {
	trampolineOnce.Do(func() { trampoline = windows.NewCallback(dispatch) })

	sessionsMu.Lock()
	nextID++
	id := nextID
	sessions[id] = s
	sessionsMu.Unlock()
	defer func() {
		sessionsMu.Lock()
		delete(sessions, id)
		sessionsMu.Unlock()
	}()

	lf := &eventTraceLogfile{
		LoggerName:          &s.name[0],
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecord,
		EventRecordCallback: trampoline,
		Context:             id,
	}
	r, _, err := procOpenTraceW.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(r) == invalidProcessTraceHandle {
		return fmt.Errorf("OpenTrace: %w", err)
	}
	s.trace = uint64(r)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	h := s.trace
	r, _, _ = procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
	if r != 0 && windows.Errno(r) != errCancelled {
		return fmt.Errorf("ProcessTrace: %w", windows.Errno(r))
	}
	return nil
}

// Close stops the session; Run returns afterwards.
func (s *Session) Close() error {
	var err error
	s.stopped.Do(func() {
		props := newProps(s.name)
		r, _, _ := procControlTraceW.Call(uintptr(s.handle), 0, uintptr(unsafe.Pointer(&props[0])), eventTraceControlStop)
		if r != 0 && windows.Errno(r) != errWMIInstNotFound {
			err = windows.Errno(r)
		}
		if s.trace != 0 {
			procCloseTrace.Call(uintptr(s.trace))
		}
	})
	return err
}

// ErrNotAdmin is returned when ETW cannot be used without elevation.
var ErrNotAdmin = errors.New("yönetici yetkisi gerekli")
