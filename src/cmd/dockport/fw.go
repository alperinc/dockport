//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"dockport/internal/core"
	"dockport/internal/firewall"
)

const fwUsage = `Kullanım: dockport fw <komut>

  status                       durum ve kurallar
  on | off                     güvenlik duvarını aç/kapat (kurallar korunur)
  block-app  <exe yolu>        uygulamanın internetini kes   [-dir out|in|both] [-lan]
  block-ip   <IP veya CIDR>    adres engelle                 [-dir out|in|both]
  allow-app <exe>            uygulamaya sor modunda izin ver
  ask [on|off]               sor modu durumu, bekleyen istekler
  block-domain <domain>        domain (ve alt domainleri)    [-dir out|in|both]
  enable | disable <id>        kuralı etkinleştir/devre dışı bırak
  rm <id>                      kuralı sil
  undo                         son değişikliği geri al
  log                          değişiklik günlüğü
  export [-o dosya]            kuralları yedekle (JSON)
  import <dosya> [-replace]    yedeği geri yükle

-lan: uygulama yalnızca yerel ağa (LAN) erişebilir, internete erişemez.
`

func token() (string, error) {
	b, err := os.ReadFile(filepath.Join(core.DataDir(), core.TokenFile))
	if err != nil {
		return "", fmt.Errorf("API belirteci okunamadı (%v). Servis çalışıyor mu?", err)
	}
	return strings.TrimSpace(string(b)), nil
}

func apiSend(method, path string, body any, v any) error {
	tok, err := token()
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://"+core.APIAddr+path, rd)
	req.Header.Set("X-Dockport-Token", tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpc.Do(req)
	if err != nil {
		return fmt.Errorf("Dockport servisine ulaşılamadı: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("API %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	if v != nil {
		return json.Unmarshal(b, v)
	}
	return nil
}

func printFW(s *firewall.Status) {
	state := "AÇIK"
	if !s.Enabled {
		state = "KAPALI"
	}
	fmt.Printf("Güvenlik duvarı: %s | WFP oturumu: %v | etkin filtre: %d\n", state, s.EngineOpen, s.Filters)
	if s.EngineError != "" {
		fmt.Println("WFP hatası:", s.EngineError)
	}
	if len(s.Rules) == 0 {
		fmt.Println("Kural yok.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tDURUM\tTÜR\tEYLEM\tYÖN\tFİLTRE\tHEDEF")
	for _, r := range s.Rules {
		st := "etkin"
		if !r.Enabled {
			st = "kapalı"
		}
		if r.Error != "" {
			st = "HATA"
		}
		target := r.Target
		if len(r.ResolvedIPs) > 0 {
			target += " → " + strings.Join(r.ResolvedIPs, ", ")
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%d\t%s\n", r.ID, st, r.Kind, r.Action, r.Direction, r.Filters, target)
		if r.Error != "" {
			fmt.Fprintf(tw, "\t\t\t\t\t\t  hata: %s\n", r.Error)
		}
	}
	tw.Flush()
}

func cmdFW(args []string, asJSONDefault bool) error {
	if len(args) == 0 {
		fmt.Print(fwUsage)
		return nil
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("fw "+sub, flag.ExitOnError)
	dir := fs.String("dir", "out", "out | in | both")
	lan := fs.Bool("lan", false, "uygulama yalnızca yerel ağa erişebilsin")
	out := fs.String("o", "", "çıktı dosyası")
	replace := fs.Bool("replace", false, "import: mevcut kuralları değiştir (varsayılan: ekle)")
	asJSON := fs.Bool("json", asJSONDefault, "JSON çıktısı")
	// Allow flags after positional arguments.
	var pos []string
	for len(args) > 0 {
		_ = fs.Parse(args)
		args = fs.Args()
		if len(args) > 0 {
			pos, args = append(pos, args[0]), args[1:]
		}
	}
	arg := func() (string, error) {
		if len(pos) == 0 {
			return "", fmt.Errorf("%s için bir değer gerekli", sub)
		}
		return strings.Join(pos, " "), nil
	}
	show := func() error {
		var s firewall.Status
		if err := apiGet("/api/v1/firewall", nil, &s); err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(&s)
		}
		printFW(&s)
		return nil
	}
	switch sub {
	case "status":
		return show()
	case "on", "off":
		if err := apiSend("POST", "/api/v1/firewall/enabled", map[string]bool{"enabled": sub == "on"}, nil); err != nil {
			return err
		}
		return show()
	case "block-app", "block-ip", "block-domain":
		t, err := arg()
		if err != nil {
			return err
		}
		r := firewall.Rule{Kind: strings.TrimPrefix(sub, "block-"), Target: t, Action: firewall.ActionBlock, Direction: *dir}
		if r.Kind == "app" {
			if abs, err := filepath.Abs(t); err == nil {
				r.Target = abs
			}
			if *lan {
				r.Action = firewall.ActionLANOnly
			}
		}
		var created firewall.Rule
		if err := apiSend("POST", "/api/v1/firewall/rules", r, &created); err != nil {
			return err
		}
		fmt.Printf("Kural %d eklendi.\n", created.ID)
		return show()
	case "allow-app":
		t, err := arg()
		if err != nil {
			return err
		}
		if abs, err := filepath.Abs(t); err == nil {
			t = abs
		}
		var created firewall.Rule
		if err := apiSend("POST", "/api/v1/firewall/rules", firewall.Rule{Kind: "app", Target: t, Action: firewall.ActionAllow, Direction: "out"}, &created); err != nil {
			return err
		}
		fmt.Printf("Kural %d eklendi (izin ver).\n", created.ID)
		return nil
	case "ask":
		if len(pos) > 0 && (pos[0] == "on" || pos[0] == "off") {
			var res struct {
				Seeded int `json:"seeded"`
			}
			if err := apiSend("POST", "/api/v1/firewall/ask", map[string]bool{"enabled": pos[0] == "on", "seed": true}, &res); err != nil {
				return err
			}
			if pos[0] == "on" {
				fmt.Printf("Sor modu açıldı; %d uygulamaya izin verildi.\n", res.Seeded)
			}
		}
		var a firewall.AskStatus
		if err := apiGet("/api/v1/firewall/ask", nil, &a); err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(&a)
		}
		fmt.Printf("Sor modu: %s (etkin: %v, Windows bileşenlerine otomatik izin: %v, çekirdek denemesi: %d)\n",
			map[bool]string{true: "açık", false: "kapalı"}[a.Enabled], a.Active, a.AutoWindows, a.KernelDrops)
		for _, p := range a.Prompts {
			fmt.Printf("  %-28s %4d deneme  son %s  %s\n", p.Remote, p.Count, p.Last.Format("15:04:05"), p.Path)
		}
		return nil
	case "enable", "disable":
		id, err := arg()
		if err != nil {
			return err
		}
		on := sub == "enable"
		if err := apiSend("PATCH", "/api/v1/firewall/rules/"+id, firewall.Patch{Enabled: &on}, nil); err != nil {
			return err
		}
		return show()
	case "rm":
		id, err := arg()
		if err != nil {
			return err
		}
		if err := apiSend("DELETE", "/api/v1/firewall/rules/"+id, nil, nil); err != nil {
			return err
		}
		fmt.Printf("Kural %s silindi (dockport fw undo ile geri alınabilir).\n", id)
		return show()
	case "undo":
		var res map[string]string
		if err := apiSend("POST", "/api/v1/firewall/undo", nil, &res); err != nil {
			return err
		}
		fmt.Println(res["undone"])
		return show()
	case "log":
		var ch []*firewall.Change
		if err := apiGet("/api/v1/firewall/changes", nil, &ch); err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(ch)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NO\tZAMAN\tİŞLEM\tAÇIKLAMA")
		for _, c := range ch {
			s := c.Summary
			if c.Undone {
				s += "  [geri alındı]"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", c.ID, c.Time.Format("2006-01-02 15:04:05"), c.Op, s)
		}
		return tw.Flush()
	case "export":
		var v json.RawMessage
		if err := apiGet("/api/v1/firewall/export", nil, &v); err != nil {
			return err
		}
		var buf bytes.Buffer
		_ = json.Indent(&buf, v, "", "  ")
		if *out == "" {
			_, err := os.Stdout.Write(buf.Bytes())
			return err
		}
		return os.WriteFile(*out, buf.Bytes(), 0o644)
	case "import":
		f, err := arg()
		if err != nil {
			return err
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		mode := "merge"
		if *replace {
			mode = "replace"
		}
		var res map[string]int
		if err := apiSend("POST", "/api/v1/firewall/import?mode="+mode, json.RawMessage(b), &res); err != nil {
			return err
		}
		fmt.Printf("%d kural içe aktarıldı (%s).\n", res["added"], mode)
		return show()
	}
	fmt.Print(fwUsage)
	return fmt.Errorf("bilinmeyen komut: fw %s", sub)
}
