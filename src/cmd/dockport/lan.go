//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"text/tabwriter"

	"dockport/internal/lanscan"
)

// cmdLAN scans the local network once and prints the devices; nothing is stored.
func cmdLAN(cidr string, ports, asJSON bool) error {
	if cidr == "" {
		nets, err := lanscan.Networks()
		if err != nil {
			return err
		}
		if len(nets) == 0 {
			return fmt.Errorf("etkin bir yerel ağ bulunamadı")
		}
		cidr = nets[0].CIDR
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := lanscan.Scan(ctx, cidr, lanscan.Options{Ports: ports, Progress: func(p int, phase string, _ []lanscan.Device) {
		fmt.Fprintf(os.Stderr, "\r%-40s %3d%%", phase, p)
	}})
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(res)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tMAC\tAD\tÜRETİCİ\tTÜR\tPORTLAR")
	for _, d := range res.Devices {
		name := d.Friendly
		if name == "" {
			name = d.Hostname
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%v\n", d.IP, d.MAC, name, d.Vendor, d.Type, d.Ports)
	}
	return tw.Flush()
}
