//go:build windows

// Command etwdump is a developer tool that prints parsed DNS-Client and
// Kernel-Network ETW events for a fixed duration (requires admin).
package main

import (
	"flag"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"dockport/internal/etw"

	"golang.org/x/sys/windows"
)

func main() {
	dur := flag.Duration("d", 15*time.Second, "süre")
	flag.Parse()
	var n, dns, netc atomic.Int64
	sguid := windows.GUID{Data1: 0x6f1d2c3a, Data2: 0x1b2c, Data3: 0x4d5e, Data4: [8]byte{0x9a, 1, 2, 3, 4, 5, 6, 0x77}}
	s, err := etw.NewSession("DockportDev", sguid, []etw.Provider{
		{GUID: etw.DNSClientGUID, Level: 5, Keywords: ^uint64(0), EventIDs: []uint16{etw.DNSQueryCompleted}},
		{GUID: etw.KernelNetworkGUID, Level: 5, Keywords: 0x30, EventIDs: []uint16{10, 11, 12, 13, 15, 26, 27, 28, 29, 31, 42, 43, 58, 59}},
	}, func(r *etw.EventRecord) {
		n.Add(1)
		if r.EventHeader.ProviderID == etw.DNSClientGUID {
			ev, err := etw.ParseDNS(r)
			if err != nil {
				fmt.Println("DNS parse err", err, r.UserDataLength)
				return
			}
			dns.Add(1)
			fmt.Printf("DNS pid=%d hdrpid=%d %s type=%d status=%d ips=%v cnames=%v\n", ev.PID, r.EventHeader.ProcessID, ev.Name, ev.Type, ev.Status, ev.IPs, ev.CNAMEs)
			return
		}
		ev, ok := etw.ParseNet(r)
		if !ok {
			fmt.Println("NET unknown id", r.EventHeader.EventDescriptor.ID, r.UserDataLength)
			return
		}
		netc.Add(1)
		if ev.Kind != etw.NetSend && ev.Kind != etw.NetRecv || netc.Load()%50 == 0 {
			fmt.Printf("NET id=%d %s kind=%d pid=%d hdrpid=%d size=%d local=%s remote=%s\n", r.EventHeader.EventDescriptor.ID, ev.Proto, ev.Kind, ev.PID, r.EventHeader.ProcessID, ev.Size, ev.Local, ev.Remote)
		}
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
	go func() { time.Sleep(*dur); s.Close() }()
	if err := s.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "run hata:", err)
	}
	fmt.Printf("TOPLAM olay=%d dns=%d net=%d\n", n.Load(), dns.Load(), netc.Load())
}
