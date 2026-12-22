//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"dockport/internal/core"
	"dockport/internal/history"
	"dockport/internal/tracker"
)

func runCore(dataDir string, d time.Duration) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if d > 0 {
		var c2 context.CancelFunc
		ctx, c2 = context.WithTimeout(ctx, d)
		defer c2()
	}
	return core.Run(ctx, dataDir)
}

func runServiceCmd(sub string, purge bool) error {
	switch sub {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err := core.Install(exe); err != nil {
			return err
		}
		fmt.Println("Servis kuruldu ve başlatıldı:", exe)
	case "uninstall":
		if err := core.Uninstall(purge); err != nil {
			return err
		}
		if purge {
			fmt.Println("Servis kaldırıldı, ETW oturumu durduruldu, veriler silindi:", core.DataDir())
		} else {
			fmt.Println("Servis kaldırıldı, ETW oturumu durduruldu. Veriler korundu:", core.DataDir())
		}
	case "status":
		fmt.Println("Servis:", core.ServiceState())
	default:
		return fmt.Errorf("kullanım: dockport service install|uninstall [-purge]|status")
	}
	return nil
}

var httpc = &http.Client{Timeout: 10 * time.Second}

func apiGet(path string, params url.Values, v any) error {
	u := "http://" + core.APIAddr + path
	if len(params) > 0 {
		u += "?" + params.Encode()
	}
	resp, err := httpc.Get(u)
	if err != nil {
		return fmt.Errorf("Dockport servisine ulaşılamadı (%s). Servis çalışıyor mu? `dockport service status`", core.APIAddr)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func cmdStatus(asJSON bool) error {
	var st map[string]any
	if err := apiGet("/api/v1/status", nil, &st); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(st)
	}
	fmt.Printf("Sürüm %v | çalışma %vs | canlı akış %v | ağ olayı %v | DNS olayı %v | ayrıştırma hatası %v\n",
		st["version"], st["uptimeSec"], st["liveFlows"], st["netEvents"], st["dnsEvents"], st["parseErrors"])
	return nil
}

func human(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

func printFlows(flows []*tracker.Flow) error {
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "BAŞLANGIÇ\tPROTO\tYÖN\tUZAK\tDOMAIN\tGÖND.\tALIN.\tPID\tUYGULAMA\tDURUM")
	for _, f := range flows {
		state := "açık"
		if f.Ended != nil {
			state = "kapandı " + f.Ended.Sub(f.Started).Round(time.Millisecond).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", f.Started.Format("01-02 15:04:05"), f.Protocol, f.Direction,
			f.Remote, f.Domain, human(f.BytesSent), human(f.BytesRecv), f.Process.PID, f.Process.Name, state)
	}
	fmt.Fprintf(tw, "\nToplam: %d\n", len(flows))
	return tw.Flush()
}

func cmdConns(q string, asJSON bool) error {
	var flows []*tracker.Flow
	if err := apiGet("/api/v1/connections", nil, &flows); err != nil {
		return err
	}
	if q != "" {
		q = strings.ToLower(q)
		var out []*tracker.Flow
		for _, f := range flows {
			if strings.Contains(strings.ToLower(f.Process.Name+" "+f.Process.Path+" "+f.Domain+" "+f.Remote.String()), q) {
				out = append(out, f)
			}
		}
		flows = out
	}
	if asJSON {
		return writeJSON(flows)
	}
	return printFlows(flows)
}

func printDNS(recs []*tracker.DNSRecord) error {
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ZAMAN\tDOMAIN\tTİP\tDURUM\tIP\tPID\tUYGULAMA")
	for _, r := range recs {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%d\t%s\n", r.Time.Format("01-02 15:04:05"), r.Domain, r.QType, r.Status,
			strings.Join(r.IPs, ","), r.Process.PID, r.Process.Name)
	}
	fmt.Fprintf(tw, "\nToplam: %d\n", len(recs))
	return tw.Flush()
}

func cmdDNS(limit int, asJSON bool) error {
	if limit == 0 {
		limit = 50
	}
	var recs []*tracker.DNSRecord
	if err := apiGet("/api/v1/dns", url.Values{"limit": {fmt.Sprint(limit)}}, &recs); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(recs)
	}
	return printDNS(recs)
}

func cmdHistory(dnsOnly bool, q, since, proto, dir string, limit int, asJSON bool) error {
	if limit == 0 {
		limit = 100
	}
	p := url.Values{"limit": {fmt.Sprint(limit)}}
	for k, v := range map[string]string{"q": q, "since": since, "proto": proto, "dir": dir} {
		if v != "" {
			p.Set(k, v)
		}
	}
	if dnsOnly {
		var recs []*tracker.DNSRecord
		if err := apiGet("/api/v1/history/dns", p, &recs); err != nil {
			return err
		}
		if asJSON {
			return writeJSON(recs)
		}
		return printDNS(recs)
	}
	var flows []*tracker.Flow
	if err := apiGet("/api/v1/history/connections", p, &flows); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(flows)
	}
	return printFlows(flows)
}

func cmdUsage(since string, asJSON bool) error {
	p := url.Values{}
	if since != "" {
		p.Set("since", since)
	}
	var us []*history.AppUsage
	if err := apiGet("/api/v1/usage", p, &us); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(us)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "UYGULAMA\tBAĞLANTI\tGÖNDERİLEN\tALINAN\tYOL")
	for _, u := range us {
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", u.Name, u.Connections, human(uint64(u.BytesSent)), human(uint64(u.BytesRecv)), u.Path)
	}
	return tw.Flush()
}

func cmdExport(kind, format, outFile, q, since, proto, dir string, limit int) error {
	switch kind {
	case "live", "connections", "dns", "usage":
	default:
		return fmt.Errorf("kullanım: dockport export live|connections|dns|usage [-format csv|json] [-o dosya]")
	}
	p := url.Values{"format": {format}}
	for k, v := range map[string]string{"q": q, "since": since, "proto": proto, "dir": dir} {
		if v != "" {
			p.Set(k, v)
		}
	}
	if limit > 0 {
		p.Set("limit", fmt.Sprint(limit))
	}
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Get("http://" + core.APIAddr + "/api/v1/export/" + kind + "?" + p.Encode())
	if err != nil {
		return fmt.Errorf("Dockport servisine ulaşılamadı (%s)", core.APIAddr)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var w io.Writer = os.Stdout
	if outFile != "" {
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	n, err := io.Copy(w, resp.Body)
	if err == nil && outFile != "" {
		fmt.Fprintf(os.Stderr, "%s yazıldı (%d bayt)\n", outFile, n)
	}
	return err
}
