package lanscan

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMergeAndEdit(t *testing.T) {
	a, b := Device{IP: "192.168.1.2", MAC: "00:00:5E:00:00:02", Ports: []int{80, 443}}, Device{IP: "192.168.1.3", MAC: "00:00:5E:00:00:03"}
	t0 := time.Now().Add(-time.Hour)
	r := merge(nil, &Result{CIDR: "192.168.1.0/24", Devices: []Device{a}}, t0, true)
	if r.Devices[0].New {
		t.Error("nothing is new in the first scan")
	}
	f := filepath.Join(t.TempDir(), "x", "devices.json")
	s := NewSession(f)
	_ = s.st.change(func(db *database) error { db.Nets["n"] = r; return nil })
	if err := s.Edit(a.MAC, "Yazıcım", "printer"); err != nil {
		t.Fatal(err)
	}
	if s.Edit("yok", "x", "") == nil || s.Edit(a.MAC, "x", "uydurma") == nil {
		t.Error("bad edits must fail")
	}
	s = NewSession(f)                   // survives a restart
	a.Ports, a.IP = nil, "192.168.1.20" // DHCP moved it; quick scan without ports
	r = merge(s.st.db.Nets["n"], &Result{Devices: []Device{a, b}}, time.Now(), false)
	if x := r.Devices[0]; x.Name != "Yazıcım" || x.UserType != "printer" || !x.FirstSeen.Equal(t0) || x.New || len(x.Ports) != 2 || x.IP != "192.168.1.20" {
		t.Errorf("%+v", x)
	}
	if !r.Devices[1].New {
		t.Error("b is new")
	}
	r = merge(r, &Result{Devices: []Device{b}}, time.Now(), true)
	if len(r.Devices) != 2 || !r.Devices[0].New || r.Devices[1].Online || r.Devices[1].Name != "Yazıcım" {
		t.Errorf("%+v", r.Devices)
	}
}

func TestIOSIsRemembered(t *testing.T) {
	awake := Device{IP: "192.168.1.2", MAC: "8A:00:00:00:00:02", RandomMAC: true, Ports: []int{62078}}
	awake.Type = classify(&awake)
	r := merge(nil, &Result{Devices: []Device{awake}}, time.Now(), true)
	asleep := awake
	asleep.Ports = nil
	asleep.Type = classify(&asleep)
	if r = merge(r, &Result{Devices: []Device{asleep}}, time.Now(), true); r.Devices[0].Type != "ios" {
		t.Errorf("type %q", r.Devices[0].Type)
	}
}

func TestNetworkID(t *testing.T) {
	home := []Network{{Name: "Ethernet", CIDR: "192.168.1.0/24", GatewayMAC: "AA:AA:AA:AA:AA:AA"}}
	cafe := []Network{{Name: "Ethernet", CIDR: "192.168.1.0/24", GatewayMAC: "BB:BB:BB:BB:BB:BB"}}
	id := networkID(home, "192.168.1.0/24")
	if !attached(home, id) || attached(cafe, id) {
		t.Error("the same range behind another router is another network")
	}
}

func TestOldFileAndTwoProcesses(t *testing.T) {
	f := filepath.Join(t.TempDir(), "devices.json")
	old := `{"192.168.1.0/24@AA:AA:AA:AA:AA:AA":{"cidr":"192.168.1.0/24","scans":4,"devices":[{"ip":"192.168.1.2","mac":"8A:00:00:00:00:02","type":"phone","ports":[62078],"key":"8A:00:00:00:00:02","online":true,"name":"Ali"}]}}`
	if err := os.WriteFile(f, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	window, tray := NewSession(f), NewSession(f)
	if err := window.Trust([]string{"8A:00:00:00:00:02"}, true); err != nil {
		t.Fatal(err)
	}
	if err := tray.SetWatch(true); err != nil { // must not undo the approval
		t.Fatal(err)
	}
	if err := window.Edit("8A:00:00:00:00:02", "Veli", ""); err != nil {
		t.Fatal(err)
	}
	s := NewSession(f)
	k := s.st.db.Nets["192.168.1.0/24@AA:AA:AA:AA:AA:AA"].Devices[0]
	if !s.st.db.Watch || !k.Trusted || k.Name != "Veli" || k.Type != "ios" {
		t.Errorf("%v %+v", s.st.db.Watch, k)
	}
}

func TestPresence(t *testing.T) {
	d := func(n string) Device { return Device{IP: "192.168.1." + n, MAC: "00:00:5E:00:00:0" + n} }
	t0 := time.Now().Add(-3 * time.Hour)
	r := merge(nil, &Result{Devices: []Device{d("2"), d("3")}}, t0, true)
	r.Devices[0].Trusted = true
	n := r.presence([]Device{d("2"), d("3"), d("4")}, t0.Add(time.Minute))
	if len(n) != 1 || n[0].Back || n[0].Device.IP != "192.168.1.4" || !r.Devices[2].New {
		t.Fatalf("%+v", n)
	}
	last := t0.Add(time.Minute)
	for i := 0; i < leaveAfter; i++ { // 3 falls silent; one missed check is not a leave
		if !r.Devices[1].Online {
			t.Fatalf("gone after %d checks", i)
		}
		r.presence([]Device{d("2"), d("4")}, last.Add(time.Duration(i+1)*WatchEvery))
	}
	ev := r.Events[len(r.Events)-1]
	if r.Devices[1].Online || ev.Kind != "leave" || !ev.At.Equal(last) {
		t.Errorf("%+v %+v", r.Devices[1], ev)
	}
	n = r.presence([]Device{d("2"), d("3"), d("4")}, t0.Add(2*time.Hour))
	if len(n) != 1 || !n[0].Back || r.Events[len(r.Events)-1].Kind != "join" {
		t.Errorf("an unapproved device that returns is reported: %+v", n)
	}
	for i := 0; i < leaveAfter; i++ {
		r.presence([]Device{d("3")}, t0.Add(130*time.Minute))
	}
	if n = r.presence([]Device{d("2"), d("3")}, t0.Add(175*time.Minute)); len(n) != 0 {
		t.Errorf("an approved device returns silently: %+v", n)
	}
}
