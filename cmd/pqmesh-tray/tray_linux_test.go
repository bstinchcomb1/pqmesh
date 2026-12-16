// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/dbus"
	"github.com/bstinchcomb1/pqmesh/internal/localapi"
)

// fake agent behind the real local API
type fakeAgent struct {
	mu    sync.Mutex
	down  bool
	calls []string
}

func (f *fakeAgent) Status(context.Context) localapi.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := localapi.Status{State: localapi.Connected, Name: "laptop", OverlayIP: "100.96.0.7", ControlUp: true,
		Peers: []localapi.Peer{{Name: "control", State: "established"}, {Name: "nas", State: "idle"}}}
	if f.down {
		st.State = localapi.Disconnected
	}
	return st
}
func (f *fakeAgent) note(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *fakeAgent) Connect(context.Context) error {
	f.note("connect")
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	return nil
}
func (f *fakeAgent) Disconnect(context.Context) error {
	f.note("disconnect")
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	return nil
}
func (f *fakeAgent) Join(context.Context, string, string) error { return errors.New("not used") }
func (f *fakeAgent) Login(context.Context, string, string) (string, error) {
	return "", errors.New("not used")
}

// The tray on a real session bus: it registers with the tray host, serves
// the StatusNotifierItem properties and the dbusmenu, and a click on
// "Connected" disconnects through the local API.
func TestTrayOnSessionBus(t *testing.T) {
	if _, err := exec.LookPath("dbus-daemon"); err != nil {
		t.Skip("no dbus-daemon")
	}
	bus := exec.Command("dbus-daemon", "--session", "--nofork", "--print-address")
	out, _ := bus.StdoutPipe()
	if err := bus.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = bus.Process.Kill(); _ = bus.Wait() })
	addr, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", strings.TrimSpace(addr))
	tok := filepath.Join(t.TempDir(), "localapi.json")
	t.Setenv("PQMESH_LOCALAPI_TOKEN", tok)
	agent := &fakeAgent{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = localapi.Serve(ctx, agent, "127.0.0.1:0", tok, "test-token-0123456789") }()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(tok); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// the tray host
	registered := make(chan string, 4)
	host, err := dbus.SessionBus(func(m *dbus.Message) (string, []any, error) {
		if m.Member == "RegisterStatusNotifierItem" && len(m.Body) == 1 {
			registered <- m.Body[0].(string)
		}
		return "", nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	if _, err := host.Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", "su", "org.kde.StatusNotifierWatcher", uint32(4)); err != nil {
		t.Fatal(err)
	}

	tr, err := startTray(200 * time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.conn.Close()
	select {
	case n := <-registered:
		if n != tr.name {
			t.Fatalf("registered %q, want %q", n, tr.name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the tray never registered with the host")
	}

	get := func(path dbus.ObjectPath, iface, prop string) any {
		r, err := host.Call(tr.name, path, "org.freedesktop.DBus.Properties", "Get", "ss", iface, prop)
		if err != nil {
			t.Fatalf("Get %s: %v", prop, err)
		}
		return r.Body[0].(dbus.Variant).Value
	}
	waitTip := func(want string) {
		for i := 0; i < 50; i++ {
			tip := get(itemPath, itemIface, "ToolTip").([]any)[3].(string)
			if strings.Contains(tip, want) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("tooltip never said %q", want)
	}
	waitTip("connected as laptop (100.96.0.7)")
	if get(itemPath, itemIface, "Menu") != menuPath || get(itemPath, itemIface, "ItemIsMenu") != true {
		t.Fatal("item does not point at its menu")
	}
	if px := get(itemPath, itemIface, "IconPixmap").([]any); len(px) != 5 {
		t.Fatalf("%d icon sizes", len(px))
	}
	if v := get(menuPath, menuIface, "Version"); v != uint32(3) {
		t.Fatalf("dbusmenu version %v", v)
	}

	layout := func() map[int32]map[string]any {
		r, err := host.Call(tr.name, menuPath, menuIface, "GetLayout", "iias", int32(0), int32(-1), []string{})
		if err != nil {
			t.Fatal(err)
		}
		items := map[int32]map[string]any{}
		for _, c := range r.Body[1].([]any)[2].([]any) {
			it := c.(dbus.Variant).Value.([]any)
			p := map[string]any{}
			for _, kv := range it[1].([]any) {
				e := kv.([]any)
				p[e[0].(string)] = e[1].(dbus.Variant).Value
			}
			items[it[0].(int32)] = p
		}
		return items
	}
	m := layout()
	if m[idToggle]["label"] != "Connected" || m[idToggle]["toggle-state"] != int32(1) || m[idToggle]["visible"] != true {
		t.Fatalf("Connected item: %v", m[idToggle])
	}
	if m[idDevices]["label"] != "1 of 2 devices connected" {
		t.Fatalf("devices item: %v", m[idDevices])
	}
	if m[idSignIn]["visible"] != false {
		t.Fatal("Sign in shown on an enrolled device")
	}

	// click "Connected": the agent disconnects, the tray follows
	if _, err := host.Call(tr.name, menuPath, menuIface, "Event", "isvu", int32(idToggle), "clicked", dbus.Variant{Sig: "i", Value: int32(0)}, uint32(0)); err != nil {
		t.Fatal(err)
	}
	waitTip("disconnected")
	if m := layout(); m[idToggle]["toggle-state"] != int32(0) {
		t.Fatalf("after the click: %v", m[idToggle])
	}
	agent.mu.Lock()
	calls := strings.Join(agent.calls, ",")
	agent.mu.Unlock()
	if calls != "disconnect" {
		t.Fatalf("agent calls %q", calls)
	}
	// a malformed call gets an error, and the tray keeps running
	if _, err := host.Call(tr.name, menuPath, menuIface, "Event", "ss", "junk", "clicked"); err == nil {
		t.Fatal("Event with a string id accepted")
	}
	if _, err := host.Call(tr.name, itemPath, "org.freedesktop.DBus.Peer", "Ping", ""); err != nil {
		t.Fatalf("tray gone after a malformed call: %v", err)
	}
}
