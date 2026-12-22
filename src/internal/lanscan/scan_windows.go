package lanscan

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Options control a scan.
type Options struct {
	Ports bool // also connect to common TCP ports and read what services say
	// Progress is called with a percentage, a phase text and the devices so far.
	Progress func(pct int, phase string, devices []Device)
}

const (
	pingWorkers = 96
	dialLimit   = 200
)

// Scan looks for devices in cidr.
func Scan(ctx context.Context, cidr string, o Options) (*Result, error) {
	pfx, err := ParseRange(cidr)
	if err != nil {
		return nil, err
	}
	nets, err := Networks()
	if err != nil {
		return nil, err
	}
	// The network whose link we are on, if any: only there ARP and multicast work.
	var link *Network
	for i := range nets {
		if a, _ := netip.ParseAddr(nets[i].IP); pfx.Contains(a) || netip.MustParsePrefix(nets[i].CIDR).Overlaps(pfx) {
			link = &nets[i]
			break
		}
	}
	report := func(pct int, phase string, ds []Device) {
		if o.Progress != nil {
			o.Progress(pct, phase, ds)
		}
	}

	report(0, "Adresler yoklanıyor", nil)
	hintCh := make(chan hints, 1)
	if link != nil {
		local, _ := netip.ParseAddr(link.IP)
		go func() { hintCh <- discover(ctx, local, multicastFrom(local), 4500*time.Millisecond) }()
	} else {
		hintCh <- hints{}
	}
	tries := 2
	if pfx.Bits() < 22 {
		tries = 1
	}
	alive, err := sweep(ctx, hosts(pfx), tries, func(done float64) { report(int(done*45), "Adresler yoklanıyor", nil) })
	if err != nil {
		return nil, err
	}
	macs := map[string]string{}
	if link != nil {
		report(45, "Yanıt vermeyen cihazlar doğrulanıyor", nil)
		macs = settle(ctx, pfx, alive)
		if a, _ := netip.ParseAddr(link.IP); pfx.Contains(a) {
			alive[link.IP] = true
			macs[link.IP] = link.mac
		}
	}
	heard := <-hintCh
	for ip := range heard { // a device that announced itself is there
		if a, err := netip.ParseAddr(ip); err == nil && pfx.Contains(a) {
			alive[ip] = true
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	devs := make([]Device, 0, len(alive))
	list := make([]string, 0, len(alive))
	for ip := range alive {
		d := Device{IP: ip, MAC: macs[ip], RandomMAC: randomMAC(macs[ip])}
		if link != nil {
			d.Self, d.Gateway = ip == link.IP, ip == link.Gateway
		}
		if h := heard[ip]; h != nil {
			d.Hostname, d.Friendly, d.Model, d.HTTPServer, d.locations = h.host, h.friendly, h.model, h.server, h.locations
			for s := range h.services {
				d.Services = append(d.Services, s)
			}
			sort.Strings(d.Services)
		}
		list = append(list, d.MAC)
		devs = append(devs, d)
	}
	vendors := lookupVendors(list)
	for i := range devs {
		devs[i].Vendor = vendors[devs[i].MAC]
	}
	sortDevices(devs)

	var mu sync.Mutex
	var wg sync.WaitGroup
	done, dials, slots := 0, make(chan struct{}, dialLimit), make(chan struct{}, 32)
	snapshot := func() []Device { return append([]Device(nil), devs...) }
	report(50, "Cihazlar inceleniyor", snapshot())
	gw := ""
	if link != nil {
		gw = link.Gateway
	}
	for i := range devs {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			mu.Lock()
			d := devs[i]
			mu.Unlock()
			inspect(ctx, &d, gw, o.Ports, dials)
			d.Type = classify(&d)
			mu.Lock()
			devs[i] = d
			done++
			pct, s := 50+done*50/len(devs), snapshot()
			mu.Unlock()
			report(pct, "Cihazlar inceleniyor", s)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &Result{CIDR: pfx.String(), Devices: devs}, nil
}

// sweep pings every address: a lost first packet (ARP, sleeping Wi-Fi) gets a second try.
func sweep(ctx context.Context, hs []netip.Addr, tries int, progress func(float64)) (map[string]bool, error) {
	alive := map[string]bool{}
	var mu sync.Mutex
	var n atomic.Int64
	total := len(hs)
	jobs := make(chan netip.Addr)
	var wg sync.WaitGroup
	var first error
	for w := 0; w < min(pingWorkers, len(hs)); w++ {
		p, err := newPinger()
		if err != nil {
			first = err
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer p.close()
			for a := range jobs {
				ok := false
				for t := 0; t < tries && !ok && ctx.Err() == nil; t++ {
					ok = p.alive(a, 1000)
				}
				if ok {
					mu.Lock()
					alive[a.String()] = true
					mu.Unlock()
				}
				if k := n.Add(1); k%16 == 0 {
					progress(float64(k) / float64(total))
				}
			}
		}()
	}
	if first != nil {
		close(jobs)
		wg.Wait()
		return nil, first
	}
feed:
	for _, a := range hs {
		select {
		case jobs <- a:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return alive, ctx.Err()
}

// settle adds devices that ignore ping but answer ARP, and returns the MAC
// addresses. Windows re-checks old neighbour entries within a few seconds of
// use, so entries still in doubt are watched until they are confirmed or gone.
func settle(ctx context.Context, pfx netip.Prefix, alive map[string]bool) map[string]string {
	macs := map[string]string{}
	for end := time.Now().Add(9 * time.Second); ; {
		pending := false
		for ip, nb := range neighbours() {
			a, err := netip.ParseAddr(ip)
			if err != nil || !pfx.Contains(a) {
				continue
			}
			if nb.state == nbReachable {
				alive[ip] = true
			}
			if alive[ip] {
				macs[ip] = nb.mac
			} else if nb.state == nbProbe || nb.state == nbDelay {
				pending = true
			}
		}
		if !pending || time.Now().After(end) || ctx.Err() != nil {
			return macs
		}
		time.Sleep(400 * time.Millisecond)
	}
}

// inspect fills in names, ports and what the services say.
func inspect(ctx context.Context, d *Device, gateway string, ports bool, dials chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var mu sync.Mutex
	run := func(fs ...func()) {
		var wg sync.WaitGroup
		for _, f := range fs {
			wg.Add(1)
			go func() { defer wg.Done(); f() }()
		}
		wg.Wait()
	}
	var routerName, ownName string
	names := []func(){
		func() { d.NetBIOS = parseNBSTAT(askUDP(ctx, net.JoinHostPort(d.IP, "137"), nbstatQuery, time.Second)) },
		func() { ownName = reverseName(ctx, net.JoinHostPort(d.IP, "5353"), d.addr()) },
	}
	if gateway != "" {
		names = append(names, func() { routerName = reverseName(ctx, net.JoinHostPort(gateway, "53"), d.addr()) })
	}
	if d.Self {
		names = nil
		d.Hostname = selfName()
	}
	run(names...)
	for _, n := range []string{ownName, routerName, d.NetBIOS} {
		if d.Hostname == "" {
			d.Hostname = n
		}
	}
	if !ports || d.Self { // connecting to ourselves says nothing about what others can reach
		return
	}
	var scan []func()
	for _, p := range tcpPorts {
		scan = append(scan, func() {
			dials <- struct{}{}
			defer func() { <-dials }()
			if ctx.Err() == nil && dialOpen(ctx, d.IP, p, 900*time.Millisecond) {
				mu.Lock()
				d.Ports = append(d.Ports, p)
				mu.Unlock()
			}
		})
	}
	run(scan...)
	sort.Ints(d.Ports)

	jobs := []func(){
		func() { probeUPnP(ctx, d) },
		func() { d.SNMP = parseSNMP(askUDP(ctx, net.JoinHostPort(d.IP, "161"), snmpQuery, time.Second)) },
	}
	web, sec := d.firstOpen(80, 8080, 8000, 81, 8008, 8081, 8088, 8123, 8888, 3000, 5000), d.firstOpen(443, 8443, 9443, 8006, 7443, 5001)
	if web > 0 {
		jobs = append(jobs, func() { probeHTTP(ctx, d, "http", web) })
	} else if sec > 0 {
		jobs = append(jobs, func() { probeHTTP(ctx, d, "https", sec) })
	}
	if sec > 0 {
		jobs = append(jobs, func() { probeTLS(ctx, d, sec) })
	}
	if p := d.firstOpen(22, 2222); p > 0 {
		jobs = append(jobs, func() { probeSSH(ctx, d, p) })
	}
	run(jobs...) // each job writes its own fields
}
