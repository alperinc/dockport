package lanscan

import (
	"context"
	"time"
)

const (
	// WatchEvery is the pause between two background checks.
	WatchEvery = 2 * time.Minute
	// leaveAfter missed checks a device counts as gone: phones sleep.
	leaveAfter = 5
	// returnAfter: an unapproved device that was away this long is reported again.
	returnAfter = 30 * time.Minute
)

// Notice is something the user should see.
type Notice struct {
	Device Known
	Back   bool // seen before but never approved, and back after a while
}

// Check looks once which devices are there: ping and ARP only, no ports, no
// questions to known devices. It does nothing unless the user switched
// watching on, and only on networks that the user has scanned before.
func (s *Session) Check(ctx context.Context) ([]Notice, error) {
	s.mu.Lock()
	s.st.load()
	on := s.st.db.Watch
	s.mu.Unlock()
	if !on {
		return nil, nil
	}
	nets, err := Networks()
	if err != nil {
		return nil, err
	}
	var out []Notice
	for i := range nets {
		n := &nets[i]
		if n.GatewayMAC == "" {
			continue // virtual switch, or the network cannot be told apart from others
		}
		id := networkID(nets, n.CIDR)
		s.mu.Lock()
		rec := s.st.db.Nets[id]
		known := map[string]bool{}
		for _, k := range rec.known() {
			known[k.Key] = true
		}
		s.mu.Unlock()
		if rec == nil {
			continue
		}
		at := time.Now()
		seen, err := presence(ctx, n)
		if err != nil {
			return out, err
		}
		if len(seen) < 2 {
			continue // only this computer: the network just went away
		}
		for j := range seen { // ask only newcomers for their name
			if d := &seen[j]; !known[d.MAC] {
				d.Vendor = lookupVendors([]string{d.MAC})[d.MAC]
				inspect(ctx, d, n.Gateway, false, nil)
				d.Type = classify(d)
			}
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		s.mu.Lock()
		err = s.st.change(func(db *database) error {
			if r := db.Nets[id]; r != nil && db.Watch {
				out = append(out, r.presence(seen, at)...)
				db.LastCheck = at
			}
			return nil
		})
		s.mu.Unlock()
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// presence lists the devices with a MAC address that are on the network now.
func presence(ctx context.Context, n *Network) ([]Device, error) {
	pfx, err := ParseRange(n.CIDR)
	if err != nil {
		return nil, err
	}
	alive, err := sweep(ctx, hosts(pfx), 1, func(float64) {})
	if err != nil {
		return nil, err
	}
	macs := settle(ctx, pfx, alive)
	macs[n.IP] = n.mac
	var out []Device
	for ip := range alive {
		if macs[ip] != "" && ip != n.IP {
			out = append(out, Device{IP: ip, MAC: macs[ip], RandomMAC: randomMAC(macs[ip]), Gateway: ip == n.Gateway})
		}
	}
	if n.mac != "" {
		out = append(out, Device{IP: n.IP, MAC: n.mac, Self: true})
	}
	sortDevices(out)
	return out, ctx.Err()
}

func (r *netRecord) anyTrusted() bool {
	for _, k := range r.Devices {
		if k.Trusted {
			return true
		}
	}
	return false
}

// presence updates the record after a background check.
func (r *netRecord) presence(seen []Device, at time.Time) []Notice {
	var out []Notice
	idx := map[string]int{}
	for i, k := range r.Devices {
		idx[k.Key] = i
	}
	here := map[string]bool{}
	for _, d := range seen {
		key := deviceKey(&d)
		here[key] = true
		i, ok := idx[key]
		if !ok {
			if len(r.Devices) >= maxKnown {
				continue
			}
			k := Known{Device: d, Key: key, FirstSeen: at, LastSeen: at, Online: true, New: true}
			r.Devices = append(r.Devices, k)
			r.event(at, "new", &k)
			out = append(out, Notice{Device: k})
			continue
		}
		k := &r.Devices[i]
		away := at.Sub(k.LastSeen)
		k.IP, k.LastSeen, k.Missed = d.IP, at, 0
		if !k.Online {
			k.Online = true
			r.event(at, "join", k)
			if !k.trusted() && r.anyTrusted() && away >= returnAfter {
				out = append(out, Notice{Device: *k, Back: true})
			}
		}
	}
	for i := range r.Devices {
		k := &r.Devices[i]
		k.fresh(at)
		if !k.Online || here[k.Key] || k.MAC == "" {
			continue
		}
		if k.Missed++; k.Missed >= leaveAfter {
			k.Online = false
			r.event(k.LastSeen, "leave", k)
		}
	}
	return out
}
