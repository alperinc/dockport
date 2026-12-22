//go:build windows

// Command dockport-ui is the desktop window: a WebView2 host showing the UI
// that the Dockport service serves on 127.0.0.1. It holds no data itself.
package main

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"dockport/internal/config"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

func msg(text string, icon uint32) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("Dockport")
	windows.MessageBox(0, t, c, icon)
}

func serviceUp() bool {
	c := &http.Client{Timeout: 2 * time.Second}
	r, err := c.Get("http://" + config.APIAddr + "/api/v1/status")
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == http.StatusOK
}

func main() {
	route := ""
	for i, a := range os.Args[1:] {
		switch {
		case a == "-tray":
			runTray()
			return
		case a == "-route" && i+2 < len(os.Args):
			if r := os.Args[i+2]; strings.HasPrefix(r, "#/") && len(r) < 64 {
				route = r
			}
		}
	}
	// Single instance per user session.
	name, _ := windows.UTF16PtrFromString(`Local\DockportUI`)
	if h, err := windows.CreateMutex(nil, false, name); err == windows.ERROR_ALREADY_EXISTS {
		_ = h
		if w := findWindow("Dockport"); w != 0 {
			setForeground(w)
		}
		return
	}

	if !serviceUp() {
		msg("Dockport servisi çalışmıyor.\n\nServisi başlatmak için yönetici olarak:\n  sc start Dockport\n\nveya Dockport'u yeniden kurun.", windows.MB_ICONWARNING)
		os.Exit(1)
	}

	dataPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "Dockport", "WebView2")
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  "Dockport",
			Width:  1280,
			Height: 820,
			IconId: 1, // RT_GROUP_ICON 1 from build/res/dockport-ui.rc
			Center: true,
		},
	})
	if w == nil {
		msg("Microsoft Edge WebView2 çalışma zamanı bulunamadı. Windows Update ile veya Microsoft'un resmi WebView2 kurulumuyla yükleyebilirsiniz.", windows.MB_ICONERROR)
		os.Exit(1)
	}
	defer w.Destroy()
	w.SetSize(1280, 820, webview2.HintNone)
	// The service accepts firewall changes only with the token from the data
	// directory (readable by interactive users). It is handed to our own origin
	// only; a plain browser never gets it and stays read-only.
	if b, err := os.ReadFile(filepath.Join(os.Getenv("ProgramData"), "Dockport", "api.token")); err == nil {
		if tok := strings.TrimSpace(string(b)); len(tok) == 64 && strings.Trim(tok, "0123456789abcdef") == "" {
			bindLAN(w, tok)
			w.Init(`if (location.origin === "http://` + config.APIAddr + `") { Object.defineProperty(window, "DOCKPORT_TOKEN", { value: "` + tok + `" }); }`)
		}
	}
	// The tray shows notifications; start it if it is not running yet.
	if exe, err := os.Executable(); err == nil {
		if c := exec.Command(exe, "-tray"); c.Start() == nil {
			c.Process.Release()
		}
	}
	w.Navigate("http://" + config.APIAddr + "/" + route)
	w.Run()
}

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW         = user32.NewProc("FindWindowW")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procShowWindow          = user32.NewProc("ShowWindow")
)

func findWindow(title string) uintptr {
	t, _ := windows.UTF16PtrFromString(title)
	h, _, _ := procFindWindowW.Call(0, uintptr(unsafePtr(t)))
	return h
}

func setForeground(h uintptr) {
	procShowWindow.Call(h, 9) // SW_RESTORE
	procSetForegroundWindow.Call(h)
}
