//go:build windows

package firewall

import (
	"context"
	"database/sql"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	_ "modernc.org/sqlite"
)

// End-to-end ask-mode test against the real WFP engine and real network.
// Needs administrator rights; uses its own dynamic WFP session and an
// in-memory database, so the installed Dockport service is not touched.
// Two private copies of curl.exe act as "known" and "unknown" programs.

func curlCopy(t *testing.T, dir, name string) string {
	src, err := os.Open(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	p := filepath.Join(dir, name)
	dst, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(dst, src)
	dst.Close()
	return p
}

func reach(exe string) bool {
	return exec.Command(exe, "-s", "-o", "NUL", "--max-time", "10", "https://github.com/").Run() == nil
}

func TestAskModeEndToEnd(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("yönetici değil")
	}
	dir := t.TempDir()
	known := curlCopy(t, dir, "curl-known.exe")
	unknown := curlCopy(t, dir, "curl-unknown.exe")
	if !reach(known) {
		t.Skip("ağ yok veya başka bir güvenlik duvarı github.com'u engelliyor")
	}

	db, _ := sql.Open("sqlite", ":memory:")
	db.SetMaxOpenConns(1)
	defer db.Close()
	m, err := New(db, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	prompts := make(chan *Prompt, 64)
	m.OnPrompt = func(p *Prompt) {
		select {
		case prompts <- p:
		default:
		}
	}
	m.Start(context.Background())
	defer m.Close()

	// 1. An allow rule must never block (regression: it used to be applied as a block).
	r, err := m.Create(Rule{Kind: KindApp, Target: known, Action: ActionAllow, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if st := m.Status(); st.Rules[0].Filters != 2 {
		t.Fatalf("allow rule filters = %d, want 2 permit filters", st.Rules[0].Filters)
	}
	if !reach(known) || !reach(unknown) {
		t.Fatal("ask mode off: allow rule or no rule must not block")
	}

	// 2. Ask mode on: unknown program is stopped and prompted, known passes.
	// Allow every running program first (as the UI seeding does), so the test
	// never cuts the real applications of this computer.
	if _, err := m.SetAsk(true, runningExes(unknown)); err != nil {
		t.Fatal(err)
	}
	if !m.AskStatus().Active {
		t.Fatalf("ask not active: %+v", m.AskStatus())
	}
	if !reach(known) {
		t.Fatal("allowed program blocked in ask mode")
	}
	if reach(unknown) {
		t.Fatal("unknown program not stopped in ask mode")
	}
	deadline := time.After(15 * time.Second)
wait:
	for {
		select {
		case p := <-prompts:
			t.Logf("prompt: %s -> %s (%s)", p.Path, p.Remote, p.Protocol)
			if sameFile(p.Path, unknown) {
				break wait
			}
		case <-deadline:
			t.Fatal("no prompt")
		}
	}

	// 3. Allowing the prompt lets the next attempt through and clears it.
	if _, err := m.Create(Rule{Kind: KindApp, Target: unknown, Action: ActionAllow, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if n := len(m.AskStatus().Prompts); n != 0 {
		t.Fatalf("prompts after allow: %d", n)
	}
	if !reach(unknown) {
		t.Fatal("program still blocked after allow")
	}

	// 4. A block rule still beats an allow decision path; delete + block.
	if err := m.Delete(r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(Rule{Kind: KindApp, Target: known, Action: ActionBlock, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if reach(known) {
		t.Fatal("block rule did not block")
	}

	// 4b. Blocked attempts are recorded with the deciding rule.
	time.Sleep(3 * time.Second) // drop events arrive asynchronously
	var sawAsk, sawRule bool
	for _, b := range m.BlockedList(time.Now().Add(-time.Minute)) {
		t.Logf("blocked: %s -> %s x%d: %s", b.Name, b.Remote, b.Count, b.Reason)
		if sameFile(b.Path, unknown) && b.RuleID == 0 {
			sawAsk = true
		}
		if sameFile(b.Path, known) && b.RuleID != 0 {
			sawRule = true
		}
	}
	if !sawAsk || !sawRule {
		t.Fatalf("blocked list: ask=%v rule=%v", sawAsk, sawRule)
	}
	gh := netip.MustParseAddr("140.82.121.3")
	if v := m.Explain(known, gh, "github.com", false); !strings.Contains(v, "engelle") {
		t.Fatalf("explain known: %q", v)
	}
	if v := m.Explain(unknown, gh, "github.com", false); !strings.Contains(v, "izin ver") {
		t.Fatalf("explain unknown: %q", v)
	}
	if v := m.Explain(`C:\yok\x.exe`, gh, "", false); v != "Sor modu: kuralı yok" {
		t.Fatalf("explain other: %q", v)
	}
	if v := m.Explain(`C:\yok\x.exe`, netip.MustParseAddr("192.168.1.1"), "", false); v != "Sor modu: yerel ağ serbest" {
		t.Fatalf("explain lan: %q", v)
	}

	// 5. Ask mode off: only the explicit block remains.
	if _, err := m.SetAsk(false, nil); err != nil {
		t.Fatal(err)
	}
	if !reach(unknown) || reach(known) {
		t.Fatal("ask off: wrong result")
	}

	// 6. Undo chain back to the start leaves no filters.
	for {
		if _, err := m.Undo(); err != nil {
			break
		}
	}
	if st := m.Status(); len(st.Rules) != 0 || st.Filters != 0 || m.AskStatus().Enabled {
		t.Fatalf("after undo: %d rules, %d filters, ask %v", len(st.Rules), st.Filters, m.AskStatus().Enabled)
	}
	if !reach(known) || !reach(unknown) {
		t.Fatal("after undo: blocked")
	}
}

func sameFile(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// runningExes lists the executables of all running processes except skip.
func runningExes(skip string) []string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []string
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID)
		if err != nil {
			continue
		}
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			if p := windows.UTF16ToString(buf[:n]); !sameFile(p, skip) {
				out = append(out, p)
			}
		}
		windows.CloseHandle(h)
	}
	return out
}
