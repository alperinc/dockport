//go:build windows

package core

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"dockport/internal/config"
	"dockport/internal/firewall"

	"golang.org/x/sys/windows"
)

// TokenFile is readable by SYSTEM, Administrators and interactive users only
// (not by services, network logons or web pages). Every request that changes
// firewall state must carry it in the X-Dockport-Token header.
const TokenFile = "api.token"

func ensureToken(dataDir string) (string, error) {
	path := filepath.Join(dataDir, TokenFile)
	if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) == 64 {
		return strings.TrimSpace(string(b)), nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;IU)")
	if err != nil {
		return "", err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	if _, err := windows.Write(h, []byte(tok)); err != nil {
		return "", err
	}
	return tok, nil
}

// requireToken wraps a state-changing handler.
func (c *Core) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c.FW == nil {
			http.Error(w, "güvenlik duvarı başlatılamadı", http.StatusServiceUnavailable)
			return
		}
		c.checkToken(next)(w, r)
	}
}

// checkToken verifies X-Dockport-Token and limits the body size.
func (c *Core) checkToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Dockport-Token")
		if c.token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(c.token)) != 1 {
			http.Error(w, "geçersiz veya eksik belirteç", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next(w, r)
	}
}

func jsonError(w http.ResponseWriter, err error, code int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errors.New("geçersiz JSON: " + err.Error())
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("geçersiz JSON: fazladan veri")
	}
	return nil
}

func (c *Core) routesFirewall(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/firewall", func(w http.ResponseWriter, r *http.Request) {
		if c.FW == nil {
			writeJSON(w, map[string]any{"enabled": false, "engineOpen": false, "engineError": c.fwErr, "rules": []any{}})
			return
		}
		writeJSON(w, c.FW.Status())
	})
	mux.HandleFunc("GET /api/v1/firewall/changes", func(w http.ResponseWriter, r *http.Request) {
		if c.FW == nil {
			writeJSON(w, []any{})
			return
		}
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n <= 0 || n > 1000 {
			n = 100
		}
		ch, err := c.FW.Changes(n)
		if err != nil {
			jsonError(w, err, 500)
			return
		}
		writeJSON(w, ch)
	})
	mux.HandleFunc("GET /api/v1/firewall/export", func(w http.ResponseWriter, r *http.Request) {
		if c.FW == nil {
			jsonError(w, errors.New("güvenlik duvarı yok"), 503)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="dockport-kurallar.json"`)
		writeJSON(w, map[string]any{"format": "dockport-rules", "version": 1, "rules": c.FW.Export()})
	})
	mux.HandleFunc("POST /api/v1/firewall/rules", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var in firewall.Rule
		if err := decodeLoose(r, &in); err != nil {
			jsonError(w, err, 400)
			return
		}
		in.Enabled = true
		rule, err := c.FW.Create(in)
		if err != nil {
			jsonError(w, err, 400)
			return
		}
		writeJSON(w, rule)
	}))
	mux.HandleFunc("PATCH /api/v1/firewall/rules/{id}", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		var p firewall.Patch
		if err := decode(r, &p); err != nil {
			jsonError(w, err, 400)
			return
		}
		rule, err := c.FW.Update(id, p)
		if err != nil {
			jsonError(w, err, 400)
			return
		}
		writeJSON(w, rule)
	}))
	mux.HandleFunc("DELETE /api/v1/firewall/rules/{id}", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err := c.FW.Delete(id); err != nil {
			jsonError(w, err, 400)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/v1/firewall/enabled", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Enabled bool `json:"enabled"`
		}
		if err := decode(r, &in); err != nil {
			jsonError(w, err, 400)
			return
		}
		if err := c.FW.SetEnabled(in.Enabled); err != nil {
			jsonError(w, err, 500)
			return
		}
		writeJSON(w, c.FW.Status())
	}))
	mux.HandleFunc("POST /api/v1/firewall/undo", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		s, err := c.FW.Undo()
		if err != nil {
			jsonError(w, err, 400)
			return
		}
		writeJSON(w, map[string]string{"undone": s})
	}))
	mux.HandleFunc("POST /api/v1/firewall/import", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Format  string           `json:"format"`
			Version int              `json:"version"`
			Rules   []*firewall.Rule `json:"rules"`
		}
		if err := decodeLoose(r, &in); err != nil {
			jsonError(w, err, 400)
			return
		}
		if in.Format != "dockport-rules" {
			jsonError(w, errors.New("dosya bir Dockport kural yedeği değil"), 400)
			return
		}
		n, err := c.FW.Import(in.Rules, r.URL.Query().Get("mode") == "replace")
		if err != nil {
			jsonError(w, err, 400)
			return
		}
		writeJSON(w, map[string]int{"added": n})
	}))
}

// decodeLoose accepts exported rules (which carry runtime fields).
func decodeLoose(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return errors.New("geçersiz JSON: " + err.Error())
	}
	return nil
}

// sameOrigin reports whether an Origin header names this service itself
// (WebView2 sends Origin on same-origin POST/PATCH/DELETE).
func sameOrigin(o string) bool {
	_, port, _ := strings.Cut(config.APIAddr, ":")
	return o == "http://127.0.0.1:"+port || o == "http://localhost:"+port
}
