//go:build windows

package main

// Tray mode (dockport-ui -tray): a notification-area icon that shows Windows
// notifications for Dockport events (ask-mode prompts, risky domains). It
// polls the local service API only and uses no WebView2 (a few MB of RAM).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"dockport/internal/config"

	"golang.org/x/sys/windows"
)

var (
	shell32               = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIconW  = shell32.NewProc("Shell_NotifyIconW")
	procRegisterClassExW  = user32.NewProc("RegisterClassExW")
	procCreateWindowExW   = user32.NewProc("CreateWindowExW")
	procDefWindowProcW    = user32.NewProc("DefWindowProcW")
	procGetMessageW       = user32.NewProc("GetMessageW")
	procTranslateMessage  = user32.NewProc("TranslateMessage")
	procDispatchMessageW  = user32.NewProc("DispatchMessageW")
	procPostQuitMessage   = user32.NewProc("PostQuitMessage")
	procLoadImageW        = user32.NewProc("LoadImageW")
	procGetSystemMetrics  = user32.NewProc("GetSystemMetrics")
	procCreatePopupMenu   = user32.NewProc("CreatePopupMenu")
	procAppendMenuW       = user32.NewProc("AppendMenuW")
	procTrackPopupMenu    = user32.NewProc("TrackPopupMenu")
	procDestroyMenu       = user32.NewProc("DestroyMenu")
	procGetCursorPos      = user32.NewProc("GetCursorPos")
	procRegisterWindowMsg = user32.NewProc("RegisterWindowMessageW")
	procGetModuleHandleW  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW")
)

const (
	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetVersion = 4
	nifMessage    = 0x1
	nifIcon       = 0x2
	nifTip        = 0x4
	nifInfo       = 0x10
	nifShowTip    = 0x80
	niifInfo      = 0x1
	niifWarning   = 0x2

	wmApp           = 0x8000
	wmTray          = wmApp + 1
	wmDestroy       = 0x0002
	wmCommand       = 0x0111
	wmContextMenu   = 0x007B
	wmLButtonDblClk = 0x0203
	ninSelect       = 0x0400
	ninBalloonClick = 0x0405

	menuOpen = 1
	menuExit = 2
)

// NOTIFYICONDATAW (x64, 976 bytes).
type notifyIconData struct {
	CbSize           uint32
	HWnd             windows.HWND
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GUIDItem         windows.GUID
	HBalloonIcon     windows.Handle
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

type winMsg struct {
	HWnd    windows.HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
}

type tray struct {
	mu        sync.Mutex
	nid       notifyIconData
	route     string // page of the last notification
	recreated uint32 // "TaskbarCreated" message id
}

var tr tray

func copyUTF16(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(s)
	if len(u) > len(dst) {
		u = append(u[:len(dst)-1], 0)
	}
	copy(dst, u)
}

func (t *tray) add() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.nid.UFlags = nifMessage | nifIcon | nifTip | nifShowTip
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&t.nid)))
	t.nid.UVersion = 4 // NOTIFYICON_VERSION_4
	procShellNotifyIconW.Call(nimSetVersion, uintptr(unsafe.Pointer(&t.nid)))
}

func (t *tray) notify(title, body, route string, warn bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.route = route
	t.nid.UFlags = nifInfo
	t.nid.SzInfo, t.nid.SzInfoTitle = [256]uint16{}, [64]uint16{}
	copyUTF16(t.nid.SzInfoTitle[:], title)
	copyUTF16(t.nid.SzInfo[:], body)
	t.nid.DwInfoFlags = niifInfo
	if warn {
		t.nid.DwInfoFlags = niifWarning
	}
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&t.nid)))
}

func (t *tray) remove() {
	t.mu.Lock()
	defer t.mu.Unlock()
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&t.nid)))
}

// openUI starts the window (or focuses the running one) on a page.
func openUI(route string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	args := []string{}
	if route != "" {
		args = append(args, "-route", route)
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: false}
	_ = cmd.Start()
	if cmd.Process != nil {
		cmd.Process.Release()
	}
}

func showMenu(hwnd uintptr) {
	m, _, _ := procCreatePopupMenu.Call()
	if m == 0 {
		return
	}
	defer procDestroyMenu.Call(m)
	open, _ := windows.UTF16PtrFromString("Dockport'u aç")
	exit, _ := windows.UTF16PtrFromString("Bildirimleri kapat (çıkış)")
	procAppendMenuW.Call(m, 0, menuOpen, uintptr(unsafe.Pointer(open)))
	procAppendMenuW.Call(m, 0x800, 0, 0) // MF_SEPARATOR
	procAppendMenuW.Call(m, 0, menuExit, uintptr(unsafe.Pointer(exit)))
	var pt struct{ X, Y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(m, 0, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
}

func wndProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	switch uint32(msg) {
	case wmTray:
		switch uint32(lparam & 0xffff) {
		case ninBalloonClick:
			tr.mu.Lock()
			r := tr.route
			tr.mu.Unlock()
			openUI(r)
		case ninSelect, wmLButtonDblClk:
			openUI("")
		case wmContextMenu:
			showMenu(hwnd)
		}
		return 0
	case wmCommand:
		switch wparam & 0xffff {
		case menuOpen:
			openUI("")
		case menuExit:
			tr.remove()
			procPostQuitMessage.Call(0)
		}
		return 0
	case wmDestroy:
		tr.remove()
		procPostQuitMessage.Call(0)
		return 0
	}
	if tr.recreated != 0 && uint32(msg) == tr.recreated {
		tr.add() // Explorer restarted
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
	return r
}

type noticeList struct {
	Seq     int64 `json:"seq"`
	Notices []struct {
		Kind  string `json:"kind"`
		Title string `json:"title"`
		Body  string `json:"body"`
		Route string `json:"route"`
	} `json:"notices"`
}

// poll fetches new notifications every few seconds. Notifications that were
// raised before the tray started are not replayed.
func poll() {
	c := &http.Client{Timeout: 3 * time.Second}
	seq := int64(-1)
	for {
		url := fmt.Sprintf("http://%s/api/v1/notifications?after=%d", config.APIAddr, max(seq, 0))
		if r, err := c.Get(url); err == nil {
			var nl noticeList
			if r.StatusCode == http.StatusOK && json.NewDecoder(r.Body).Decode(&nl) == nil {
				if nl.Seq < seq {
					seq = 0 // service restarted: counters began again
				} else if seq < 0 {
					seq = nl.Seq
				} else if len(nl.Notices) > 0 {
					seq = nl.Seq
					last := nl.Notices[len(nl.Notices)-1]
					body := last.Body
					if n := len(nl.Notices) - 1; n > 0 {
						body += fmt.Sprintf(" (+%d bildirim daha)", n)
					}
					tr.notify(last.Title, body, last.Route, last.Kind == "threat")
				}
			}
			r.Body.Close()
		}
		time.Sleep(3 * time.Second)
	}
}

func runTray() {
	name, _ := windows.UTF16PtrFromString(`Local\DockportTray`)
	if _, err := windows.CreateMutex(nil, false, name); err == windows.ERROR_ALREADY_EXISTS {
		return
	}
	if unsafe.Sizeof(notifyIconData{}) != 976 {
		panic("NOTIFYICONDATAW size")
	}
	runtime.LockOSThread()
	hinst, _, _ := procGetModuleHandleW.Call(0)
	cls, _ := windows.UTF16PtrFromString("DockportTray")
	wc := wndClassEx{LpfnWndProc: syscall.NewCallback(wndProc), HInstance: windows.Handle(hinst), LpszClassName: cls}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, 0, 0, hinst, 0)
	if hwnd == 0 {
		return
	}
	tc, _ := windows.UTF16PtrFromString("TaskbarCreated")
	rc, _, _ := procRegisterWindowMsg.Call(uintptr(unsafe.Pointer(tc)))
	tr.recreated = uint32(rc)
	cx, _, _ := procGetSystemMetrics.Call(49) // SM_CXSMICON
	cy, _, _ := procGetSystemMetrics.Call(50)
	icon, _, _ := procLoadImageW.Call(hinst, 1, 1 /* IMAGE_ICON */, cx, cy, 0)
	tr.nid = notifyIconData{HWnd: windows.HWND(hwnd), UID: 1, UCallbackMessage: wmTray, HIcon: windows.Handle(icon)}
	tr.nid.CbSize = uint32(unsafe.Sizeof(tr.nid))
	copyUTF16(tr.nid.SzTip[:], "Dockport")
	tr.add()
	go poll()
	go watchLAN()
	var m winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
