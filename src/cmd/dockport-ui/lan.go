//go:build windows

package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"dockport/internal/lanscan"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

func devicesFile() string {
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "Dockport", "devices.json")
}

// watchLAN runs in the tray process: while the user has switched it on, it
// checks every few minutes who is on the network and reports newcomers.
func watchLAN() {
	s := lanscan.NewSession(devicesFile())
	next := time.Now().Add(20 * time.Second) // let the network come up after logon
	for on := s.Watching(); ; {
		time.Sleep(5 * time.Second)
		now := s.Watching()
		if now && !on {
			next = time.Now() // just switched on
		}
		if on = now; !on || time.Now().Before(next) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		ns, _ := s.Check(ctx) // a failed check is repeated at the next turn; the page shows when the last one succeeded
		cancel()
		next = time.Now().Add(lanscan.WatchEvery)
		if len(ns) > 0 {
			title, body := lanNotice(ns)
			tr.notify(title, body, "#/devices", true)
		}
	}
}

func lanNotice(ns []lanscan.Notice) (title, body string) {
	n := ns[0]
	title = "Ağa yeni bir cihaz bağlandı"
	if n.Back {
		title = "Tanımadığın cihaz yeniden bağlandı"
	}
	name := "Adını bildirmeyen cihaz"
	for _, s := range []string{n.Device.Name, n.Device.Friendly, n.Device.Hostname, n.Device.Vendor} {
		if s != "" {
			name = s
			break
		}
	}
	body = name + " · " + n.Device.IP
	if len(ns) > 1 {
		body += fmt.Sprintf(" (+%d cihaz daha)", len(ns)-1)
	}
	return title, body
}

// bindLAN gives the page the device scan. It runs in this process with the
// user's rights, not in the SYSTEM service. Bound functions are visible to any
// page in the window, so each call must carry the token only our page has.
func bindLAN(w webview2.WebView, token string) {
	s := lanscan.NewSession(devicesFile())
	ok := func(t string) error {
		if subtle.ConstantTimeCompare([]byte(t), []byte(token)) != 1 {
			return errors.New("geçersiz belirteç")
		}
		return nil
	}
	_ = w.Bind("dockportLanState", func(t string) (lanscan.State, error) {
		if err := ok(t); err != nil {
			return lanscan.State{}, err
		}
		return s.State(), nil
	})
	_ = w.Bind("dockportLanStart", func(t, cidr string, ports bool) error {
		if err := ok(t); err != nil {
			return err
		}
		return s.Start(cidr, ports)
	})
	_ = w.Bind("dockportLanCancel", func(t string) error {
		if err := ok(t); err != nil {
			return err
		}
		s.Cancel()
		return nil
	})
	_ = w.Bind("dockportLanEdit", func(t, key, name, typ string) error {
		if err := ok(t); err != nil {
			return err
		}
		return s.Edit(key, name, typ)
	})
	_ = w.Bind("dockportLanTrust", func(t string, keys []string, on bool) error {
		if err := ok(t); err != nil {
			return err
		}
		return s.Trust(keys, on)
	})
	_ = w.Bind("dockportLanWatch", func(t string, on bool) error {
		if err := ok(t); err != nil {
			return err
		}
		return s.SetWatch(on)
	})
	_ = w.Bind("dockportLanForget", func(t string) error {
		if err := ok(t); err != nil {
			return err
		}
		return s.Forget()
	})
	_ = w.Bind("dockportLanOpen", func(t, ip, kind string) error {
		if err := ok(t); err != nil {
			return err
		}
		return openDevice(s, ip, kind)
	})
}

// openDevice opens the web page or remote desktop of a scanned device. The
// address comes from the scan, never from free text.
func openDevice(s *lanscan.Session, ip, kind string) error {
	d, found := s.Has(ip)
	if !found {
		return errors.New("cihaz son taramada yok")
	}
	port := map[string]int{"http": 80, "https": 443, "rdp": 3389}[kind]
	if port == 0 || !slices.Contains(d.Ports, port) {
		return errors.New("bu hizmet cihazda açık görünmüyor")
	}
	if kind == "rdp" {
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			return err
		}
		c := exec.Command(filepath.Join(sys, "mstsc.exe"), "/v:"+d.IP)
		if err := c.Start(); err != nil {
			return err
		}
		return c.Process.Release()
	}
	verb, _ := windows.UTF16PtrFromString("open")
	url, _ := windows.UTF16PtrFromString(kind + "://" + d.IP + "/")
	return windows.ShellExecute(0, verb, url, nil, nil, windows.SW_SHOWNORMAL)
}
