//go:build windows

// Command dockport is the stage-1 CLI: real-time connection monitoring based on
// the system's real socket tables. No simulated data.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"text/tabwriter"
	"time"

	"dockport/internal/core"
	"dockport/internal/monitor"
)

const usage = `dockport ` + core.Version + ` - Windows ağ izleyici

Yerel (servis gerekmez):
  dockport snapshot [-json] [-listen] [-timewait]   Anlık bağlantı listesi (IP Helper)
  dockport apps     [-json]                         Uygulama bazlı özet
  dockport watch    [-interval 1s] [-json]          Açılan/kapanan bağlantıları izle
  dockport lan      [-net 192.168.1.0/24] [-noports] [-json]  Yerel ağdaki cihazları tara

Servis (yönetici):
  dockport service install|uninstall [-purge]|status
  dockport run [-duration 0] [-data DIR]            Çekirdeği ön planda çalıştır (geliştirme)

Servisten okuma (yönetici gerekmez):
  dockport status
  dockport conns   [-q metin] [-json]               Canlı bağlantılar (ETW, domain, bayt)
  dockport dns     [-limit 50] [-json]              Son DNS sorguları
  dockport history [-q metin] [-since 24h] [-proto tcp|udp] [-dir in|out] [-limit 100] [-dns] [-json]
  dockport usage   [-since 24h] [-json]             Uygulama bazlı veri kullanımı
  dockport export  live|connections|dns|usage [-format csv|json] [-o dosya] [-q] [-since] [-proto] [-dir] [-limit]
  dockport fw      güvenlik duvarı: status|on|off|block-app|block-ip|block-domain|enable|disable|rm|undo|log|export|import
`

func main() {
	if core.IsService() {
		if err := core.RunService(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "fw" {
		if err := cmdFW(args, false); err != nil {
			fmt.Fprintln(os.Stderr, "hata:", err)
			os.Exit(1)
		}
		return
	}
	sub := ""
	if (cmd == "service" || cmd == "export") && len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	asJSON := fs.Bool("json", false, "JSON çıktısı")
	listen := fs.Bool("listen", false, "dinleyen TCP soketlerini ve UDP bağlamalarını da göster")
	timeWait := fs.Bool("timewait", false, "PID 0'a ait (TIME_WAIT vb.) TCP kayıtlarını da göster")
	interval := fs.Duration("interval", time.Second, "watch için yoklama aralığı")
	duration := fs.Duration("duration", 0, "run: bu süre sonunda dur (0 = Ctrl+C'ye kadar)")
	dataDir := fs.String("data", core.DataDir(), "run: veri dizini")
	purge := fs.Bool("purge", false, "uninstall: geçmiş veritabanını ve logları da sil")
	q := fs.String("q", "", "arama metni (uygulama, yol, domain, IP)")
	since := fs.String("since", "", "başlangıç: süre (24h) veya RFC3339")
	proto := fs.String("proto", "", "tcp | udp")
	dir := fs.String("dir", "", "in | out")
	limit := fs.Int("limit", 0, "en fazla kayıt")
	format := fs.String("format", "csv", "export: json | csv")
	outFile := fs.String("o", "", "export: çıktı dosyası (boş = standart çıktı)")
	dnsOnly := fs.Bool("dns", false, "history: DNS sorgularında ara")
	lanNet := fs.String("net", "", "lan: taranacak ağ (boş = bağlı olunan ağ)")
	noPorts := fs.Bool("noports", false, "lan: port taraması yapma")
	_ = fs.Parse(args)

	m := monitor.New()
	var err error
	switch cmd {
	case "snapshot":
		err = runSnapshot(m, monitor.Options{IncludeListeners: *listen, IncludeTimeWait: *timeWait}, *asJSON)
	case "apps":
		err = runApps(m, *asJSON)
	case "watch":
		err = runWatch(m, *interval, *asJSON)
	case "lan":
		err = cmdLAN(*lanNet, !*noPorts, *asJSON)
	case "run":
		err = runCore(*dataDir, *duration)
	case "service":
		err = runServiceCmd(sub, *purge)
	case "status":
		err = cmdStatus(*asJSON)
	case "conns":
		err = cmdConns(*q, *asJSON)
	case "dns":
		err = cmdDNS(*limit, *asJSON)
	case "history":
		err = cmdHistory(*dnsOnly, *q, *since, *proto, *dir, *limit, *asJSON)
	case "usage":
		err = cmdUsage(*since, *asJSON)
	case "export":
		err = cmdExport(sub, *format, *outFile, *q, *since, *proto, *dir, *limit)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func runSnapshot(m *monitor.Monitor, opt monitor.Options, asJSON bool) error {
	entries, err := m.Snapshot(opt)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(entries)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PROTO\tYÖN\tYEREL\tUZAK\tPID\tUYGULAMA")
	for _, e := range entries {
		remote := ""
		if e.Direction != monitor.Listen {
			remote = fmt.Sprintf("%s:%d", e.RemoteIP, e.RemotePort)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s:%d\t%s\t%d\t%s\n", e.Protocol, e.Direction, e.LocalIP, e.LocalPort, remote, e.Process.PID, e.Process.Name)
	}
	fmt.Fprintf(tw, "\nToplam: %d\n", len(entries))
	return tw.Flush()
}

func runApps(m *monitor.Monitor, asJSON bool) error {
	entries, err := m.Snapshot(monitor.Options{IncludeListeners: true})
	if err != nil {
		return err
	}
	apps := monitor.GroupByApp(entries)
	if asJSON {
		return writeJSON(apps)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "UYGULAMA\tGİDEN\tGELEN\tDİNLEYEN\tUZAK IP\tPID\tYOL")
	for _, a := range apps {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%v\t%s\n", a.Name, a.Outbound, a.Inbound, a.Listening, a.RemoteHosts, a.PIDs, a.Path)
	}
	return tw.Flush()
}

type event struct {
	Time  time.Time      `json:"time"`
	Event string         `json:"event"` // open | close
	Entry *monitor.Entry `json:"entry"`
}

func runWatch(m *monitor.Monitor, interval time.Duration, asJSON bool) error {
	opt := monitor.Options{}
	if _, err := m.Snapshot(opt); err != nil {
		return err
	}
	m.Diff() // baseline: existing connections are not reported as new
	fmt.Fprintf(os.Stderr, "İzleniyor (aralık %s). Çıkmak için Ctrl+C.\n", interval)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	t := time.NewTicker(interval)
	defer t.Stop()
	enc := json.NewEncoder(os.Stdout)
	for {
		select {
		case <-stop:
			return nil
		case <-t.C:
			if _, err := m.Snapshot(opt); err != nil {
				return err
			}
			opened, closed := m.Diff()
			now := time.Now()
			for _, e := range opened {
				if asJSON {
					_ = enc.Encode(event{now, "open", e})
				} else {
					fmt.Printf("%s + %s\n", now.Format("15:04:05"), e)
				}
			}
			for _, e := range closed {
				if asJSON {
					_ = enc.Encode(event{now, "close", e})
				} else {
					fmt.Printf("%s - %s\n", now.Format("15:04:05"), e)
				}
			}
		}
	}
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
