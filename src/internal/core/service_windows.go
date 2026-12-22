//go:build windows

package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dockport/internal/etw"
	"dockport/internal/log"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// ServiceName is the Windows service name.
const ServiceName = "Dockport"

type handler struct{ dataDir string }

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, h.dataDir) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				log.Errorf("servis durdu: %s", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// IsService reports whether the process was started by the SCM.
func IsService() bool {
	ok, _ := svc.IsWindowsService()
	return ok
}

// RunService runs under the service control manager.
func RunService() error {
	dir := DataDir()
	if err := ensureDataDir(dir); err == nil {
		p := filepath.Join(dir, "dockport.log")
		if st, err := os.Stat(p); err == nil && st.Size() > 5<<20 {
			_ = os.Rename(p, p+".1")
		}
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			log.SetOutput(f)
		}
	}
	return svc.Run(ServiceName, &handler{dataDir: DataDir()})
}

// Install registers the service (auto start, LocalSystem) with restart-on-failure.
func Install(exePath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return adminHint(err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(ServiceName); err == nil {
		s.Close()
		return fmt.Errorf("servis zaten kurulu")
	}
	s, err := m.CreateService(ServiceName, exePath, mgr.Config{
		DisplayName:  "Dockport",
		Description:  "Dockport yerel ağ izleme servisi (bağlantılar, DNS, geçmiş). Buluta veri göndermez.",
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
	}, "service")
	if err != nil {
		return adminHint(err)
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}, 86400)
	return s.Start()
}

// Uninstall stops and removes the service, stops the ETW session and
// optionally deletes all local data. Leaves no Dockport state behind.
func Uninstall(purge bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return adminHint(err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(ServiceName); err == nil {
		if st, err := s.Query(); err == nil && st.State != svc.Stopped {
			_, _ = s.Control(svc.Stop)
			for i := 0; i < 40; i++ {
				time.Sleep(500 * time.Millisecond)
				if st, err := s.Query(); err != nil || st.State == svc.Stopped {
					break
				}
			}
		}
		if err := s.Delete(); err != nil {
			s.Close()
			return err
		}
		s.Close()
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return adminHint(err)
	}
	_ = etw.Stop(SessionName)
	if purge {
		if err := os.RemoveAll(DataDir()); err != nil {
			return fmt.Errorf("veri silinemedi: %w", err)
		}
	}
	return nil
}

// ServiceState returns a human readable service state.
func ServiceState() string {
	m, err := mgr.Connect()
	if err != nil {
		// Non-admins cannot connect with full access; fall back to sc-like query.
		return queryStateLimited()
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return "kurulu değil"
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "bilinmiyor"
	}
	return stateName(st.State)
}

func queryStateLimited() string {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "bilinmiyor"
	}
	defer windows.CloseServiceHandle(scm)
	n, _ := windows.UTF16PtrFromString(ServiceName)
	h, err := windows.OpenService(scm, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "kurulu değil"
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return "bilinmiyor"
	}
	return stateName(svc.State(st.CurrentState))
}

func stateName(s svc.State) string {
	switch s {
	case svc.Running:
		return "çalışıyor"
	case svc.Stopped:
		return "durdu"
	case svc.StartPending:
		return "başlıyor"
	case svc.StopPending:
		return "duruyor"
	}
	return fmt.Sprint(s)
}

func adminHint(err error) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("%w — yönetici olarak çalıştırın", err)
	}
	return err
}
