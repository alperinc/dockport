//go:build windows

// Package core wires the ETW session, the flow tracker, the history database
// and the local API together. It runs in the Windows service (or in the
// foreground with `dockport run` for development).
package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"dockport/internal/config"
	"dockport/internal/etw"
	"dockport/internal/firewall"
	"dockport/internal/history"
	"dockport/internal/intel"
	"dockport/internal/log"
	"dockport/internal/tracker"

	"golang.org/x/sys/windows"
)

const (
	// SessionName is visible in `logman query -ets`.
	SessionName = "DockportTrace"
	// APIAddr is the loopback-only API address.
	APIAddr = config.APIAddr
	// Retention of history records.
	Retention = 30 * 24 * time.Hour
	Version   = config.Version
)

// sessionGUID identifies Dockport's ETW session.
var sessionGUID = windows.GUID{Data1: 0x8b6c1a52, Data2: 0x3d0e, Data3: 0x4f7a, Data4: [8]byte{0x9e, 0x21, 0x5c, 0x6a, 0x0d, 0x4b, 0x7f, 0x13}}

// Providers enabled by Dockport.
var Providers = []etw.Provider{
	{GUID: etw.KernelProcessGUID, Level: 4, Keywords: 0x10, EventIDs: []uint16{etw.ProcessStart, etw.ProcessStop}},
	{GUID: etw.DNSClientGUID, Level: 5, Keywords: ^uint64(0), EventIDs: []uint16{etw.DNSQueryCompleted}},
	{GUID: etw.KernelNetworkGUID, Level: 5, Keywords: 0x30, EventIDs: []uint16{
		etw.TCP4Send, etw.TCP4Recv, etw.TCP4Connect, etw.TCP4Disconnect, etw.TCP4Accept,
		etw.TCP6Send, etw.TCP6Recv, etw.TCP6Connect, etw.TCP6Disconnect, etw.TCP6Accept,
		etw.UDP4Send, etw.UDP4Recv, etw.UDP6Send, etw.UDP6Recv,
	}},
}

// DataDir returns %ProgramData%\Dockport.
func DataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "Dockport")
}

// ensureDataDir creates the data directory readable/writable only by SYSTEM
// and Administrators (history contains private browsing information).
func ensureDataDir(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(dir)
	return windows.CreateDirectory(p, sa)
}

// Core is a running instance.
type Core struct {
	Tracker  *tracker.Tracker
	DB       *history.DB
	Started  time.Time
	session  *etw.Session
	srv      *http.Server
	etwErr   error
	FW       *firewall.Manager
	Intel    *intel.Manager
	intelErr string
	fwErr    string
	token    string
	notes    notifier
}

// Run starts everything and blocks until ctx is cancelled.
func Run(ctx context.Context, dataDir string) error {
	if err := ensureDataDir(dataDir); err != nil {
		return fmt.Errorf("veri dizini: %w", err)
	}
	db, err := history.Open(filepath.Join(dataDir, "history.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.MarkOpenAsEnded(); err != nil {
		log.Warningf("history: %s", err)
	}

	c := &Core{DB: db, Tracker: tracker.New(db), Started: time.Now()}
	c.notes.threat = map[string]time.Time{}
	c.Tracker.DNSRecordHook = c.onDNSRecord

	if tok, err := ensureToken(dataDir); err != nil {
		log.Errorf("API belirteci: %s", err)
	} else {
		c.token = tok
	}
	if im, err := intel.New(db.SQL(), bundledDataDir(), filepath.Join(dataDir, "intel"), Version); err != nil {
		c.intelErr = err.Error()
		log.Errorf("intel: %s", err)
	} else {
		c.Intel = im
		defer im.Close()
		go im.Run(ctx)
		st := im.Status()
		log.Infof("intel: %d domain, veri dizini %s", st.Domains, bundledDataDir())
	}
	self, _ := os.Executable()
	if fw, err := firewall.New(db.SQL(), self, nil); err != nil {
		c.fwErr = err.Error()
		log.Errorf("firewall: %s", err)
	} else {
		c.FW = fw
		c.Tracker.DNSHook = fw.OnDNS
		fw.OnPrompt = c.onPrompt
		fw.Start(ctx)
		defer fw.Close()
	}

	c.session, err = etw.NewSession(SessionName, sessionGUID, Providers, c.Tracker.OnEvent)
	if err != nil {
		return fmt.Errorf("ETW: %w", err)
	}
	etwDone := make(chan error, 1)
	go func() { etwDone <- c.session.Run() }()
	defer c.session.Close()
	log.Infof("ETW oturumu başladı (%s)", SessionName)

	ln, err := net.Listen("tcp", APIAddr)
	if err != nil {
		return fmt.Errorf("API dinlenemedi: %w", err)
	}
	c.srv = &http.Server{Handler: c.apiHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := c.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("API: %s", err)
		}
	}()
	defer c.srv.Close()
	log.Infof("API: http://%s", APIAddr)

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	if n, err := db.Prune(Retention); err == nil && n > 0 {
		log.Infof("history: %d eski kayıt silindi", n)
	}

	for {
		select {
		case <-ctx.Done():
			log.Infof("durduruluyor")
			_ = c.Tracker.Tick(time.Now())
			return nil
		case err := <-etwDone:
			c.etwErr = err
			return fmt.Errorf("ETW oturumu beklenmedik şekilde bitti: %v", err)
		case now := <-tick.C:
			if err := c.Tracker.Tick(now); err != nil {
				log.Warningf("tick: %s", err)
			}
		case <-prune.C:
			if _, err := db.Prune(Retention); err != nil {
				log.Warningf("prune: %s", err)
			}
		}
	}
}
