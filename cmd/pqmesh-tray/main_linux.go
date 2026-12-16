// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// pqmesh-tray on Linux: a StatusNotifierItem (the tray protocol of KDE,
// XFCE, Cinnamon, MATE, Budgie, and GNOME with the AppIndicator extension)
// with a dbusmenu: status light, Connected switch, Sign in, Copy my address.
// It talks to the pqmesh service through its local API (group pqmesh).
package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/dbus"
	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/localapi"
	"github.com/bstinchcomb1/pqmesh/internal/version"
)

const (
	itemPath  = dbus.ObjectPath("/StatusNotifierItem")
	menuPath  = dbus.ObjectPath("/MenuBar")
	itemIface = "org.kde.StatusNotifierItem"
	menuIface = "com.canonical.dbusmenu"
	propIface = "org.freedesktop.DBus.Properties"
)

// menu item ids
const (
	idStatus = iota + 1
	idDevices
	idSep1
	idToggle
	idCopy
	idSignIn
	idSep2
	idVersion
	idQuit
)

type tray struct {
	conn *dbus.Conn
	name string
	mu   sync.Mutex
	st   localapi.Status
	err  error
	rev  uint32
	last string // icon/tooltip key, to signal changes only
	busy bool
	pix  map[string][]any
}

func main() {
	t, err := startTray(30 * time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqmesh-tray:", err)
		os.Exit(1)
	}
	<-t.conn.Done()
}

// startTray connects to the session bus, takes an item name, and starts
// registering with the tray host and polling the agent.
func startTray(every time.Duration) (*tray, error) {
	t := &tray{pix: map[string][]any{}, rev: 1, err: errors.New("starting")}
	for name, c := range map[string][3]byte{"on": {0x2E, 0xA0, 0x43}, "off": {0x9E, 0x9E, 0x9E}, "wait": {0xF2, 0xA9, 0x00}, "bad": {0xD3, 0x2F, 0x2F}} {
		for _, s := range []int{16, 22, 24, 32, 48} {
			t.pix[name] = append(t.pix[name], []any{int32(s), int32(s), circle(s, c)})
		}
	}
	conn, err := dbus.SessionBus(t.handle)
	if err != nil {
		return nil, fmt.Errorf("%w (it needs a desktop session)", err)
	}
	t.conn = conn
	name := fmt.Sprintf("org.kde.StatusNotifierItem-%d-1", os.Getpid())
	if _, err := conn.Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", "su", name, uint32(4)); err != nil {
		conn.Close()
		return nil, err
	}
	t.name = name
	go t.register(name, every)
	go t.poll()
	return t, nil
}

// register announces the item to the tray host, and again every half
// minute (a host that starts or restarts later finds it).
func (t *tray) register(name string, every time.Duration) {
	warned := false
	for {
		_, err := t.conn.Call("org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher",
			"RegisterStatusNotifierItem", "s", name)
		if err != nil && !warned {
			fmt.Fprintln(os.Stderr, "pqmesh-tray: no system tray in this desktop yet (on GNOME, enable the AppIndicator extension); still trying:", err)
			warned = true
		} else if err == nil {
			warned = false
		}
		time.Sleep(every)
	}
}

func (t *tray) poll() {
	for {
		var st localapi.Status
		c, err := localapi.Dial("")
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			st, err = c.Status(ctx)
			cancel()
		}
		t.mu.Lock()
		prev, _, _ := t.look()
		t.st, t.err = st, err
		light, tip, _ := t.look()
		key := light + "|" + tip + "|" + st.State + "|" + fmt.Sprint(len(st.Peers))
		changed := key != t.last
		t.last = key
		if changed {
			t.rev++
		}
		rev := t.rev
		t.mu.Unlock()
		if changed {
			_ = t.conn.Emit(itemPath, itemIface, "NewIcon", "")
			_ = t.conn.Emit(itemPath, itemIface, "NewToolTip", "")
			_ = t.conn.Emit(menuPath, menuIface, "LayoutUpdated", "ui", rev, int32(0))
			if prev != "on" && light == "on" && prev != "" {
				t.notify("Connected as " + st.Name)
			}
		}
		time.Sleep(3 * time.Second)
	}
}

// look: the light, the one-line summary, enrolled. Callers hold t.mu.
func (t *tray) look() (string, string, bool) {
	s := t.st
	switch {
	case t.err != nil:
		return "off", "the pqmesh service is not running (" + t.err.Error() + ")", false
	case s.State == localapi.NeedsLogin:
		if s.Login != nil {
			return "wait", "finish signing in in your browser", false
		}
		return "wait", "not signed in", false
	case s.State == localapi.Disconnected:
		return "off", "disconnected", true
	case s.State == localapi.Starting:
		return "wait", "starting", true
	case s.Error != "":
		return "bad", s.Error, true
	case !s.ControlUp:
		return "wait", "connecting", true
	}
	return "on", fmt.Sprintf("connected as %s (%s)", s.Name, s.OverlayIP), true
}

func (t *tray) itemProps() map[string]dbus.Variant {
	t.mu.Lock()
	light, tip, _ := t.look()
	pix := t.pix[light]
	t.mu.Unlock()
	return map[string]dbus.Variant{
		"Category":   {Sig: "s", Value: "ApplicationStatus"},
		"Id":         {Sig: "s", Value: "pqmesh"},
		"Title":      {Sig: "s", Value: "pqmesh"},
		"Status":     {Sig: "s", Value: "Active"},
		"WindowId":   {Sig: "i", Value: int32(0)},
		"IconName":   {Sig: "s", Value: ""},
		"IconPixmap": {Sig: "a(iiay)", Value: pix},
		"ToolTip":    {Sig: "(sa(iiay)ss)", Value: []any{"", []any{}, "pqmesh", tip}},
		"ItemIsMenu": {Sig: "b", Value: true},
		"Menu":       {Sig: "o", Value: menuPath},
	}
}

func (t *tray) menuItems() []any {
	t.mu.Lock()
	_, tip, enrolled := t.look()
	s, err := t.st, t.err
	rev := t.rev
	t.mu.Unlock()
	up := 0
	for _, p := range s.Peers {
		if p.State == "established" {
			up++
		}
	}
	item := func(id int, props map[string]dbus.Variant) dbus.Variant {
		return dbus.Variant{Sig: "(ia{sv}av)", Value: []any{int32(id), props, []any{}}}
	}
	label := func(l string, enabled, visible bool) map[string]dbus.Variant {
		return map[string]dbus.Variant{"label": dbus.MakeVariant(l), "enabled": dbus.MakeVariant(enabled), "visible": dbus.MakeVariant(visible)}
	}
	sep := map[string]dbus.Variant{"type": dbus.MakeVariant("separator")}
	toggle := label("Connected", true, enrolled)
	toggle["toggle-type"] = dbus.MakeVariant("checkmark")
	on := int32(1)
	if s.State == localapi.Disconnected {
		on = 0
	}
	toggle["toggle-state"] = dbus.MakeVariant(on)
	_ = rev
	return []any{
		item(idStatus, label(tip, false, true)),
		item(idDevices, label(fmt.Sprintf("%d of %d devices connected", up, len(s.Peers)), false, enrolled)),
		item(idSep1, sep),
		item(idToggle, toggle),
		item(idCopy, label("Copy my address ("+s.OverlayIP+")", true, enrolled && s.OverlayIP != "")),
		item(idSignIn, label("Sign in (paste from clipboard)", true, err == nil && !enrolled)),
		item(idSep2, sep),
		item(idVersion, label(version.String("pqmesh"), false, true)),
		item(idQuit, label("Quit (stays connected)", true, true)),
	}
}

func props(v dbus.Variant) map[string]dbus.Variant {
	return v.Value.([]any)[1].(map[string]dbus.Variant)
}

func (t *tray) handle(m *dbus.Message) (string, []any, error) {
	switch m.Interface + "." + m.Member {
	case "org.freedesktop.DBus.Peer.Ping":
		return "", nil, nil
	case "org.freedesktop.DBus.Introspectable.Introspect":
		return "s", []any{introspect(m.Path)}, nil
	case propIface + ".GetAll":
		if m.Path == menuPath {
			return "a{sv}", []any{menuProps()}, nil
		}
		return "a{sv}", []any{t.itemProps()}, nil
	case propIface + ".Get":
		if len(m.Body) == 2 {
			name, _ := m.Body[1].(string)
			all := t.itemProps()
			if m.Path == menuPath {
				all = menuProps()
			}
			if v, ok := all[name]; ok {
				return "v", []any{v}, nil
			}
		}
		return "", nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownProperty", Msg: "no such property"}
	case itemIface + ".Activate", itemIface + ".SecondaryActivate", itemIface + ".ContextMenu", itemIface + ".Scroll":
		return "", nil, nil // ItemIsMenu: the host shows the menu
	case menuIface + ".GetLayout":
		t.mu.Lock()
		rev := t.rev
		t.mu.Unlock()
		root := []any{int32(0), map[string]dbus.Variant{"children-display": dbus.MakeVariant("submenu")}, t.menuItems()}
		return "u(ia{sv}av)", []any{rev, root}, nil
	case menuIface + ".GetGroupProperties":
		want := map[int32]bool{}
		if len(m.Body) > 0 {
			for _, id := range m.Body[0].([]any) {
				want[id.(int32)] = true
			}
		}
		var out []any
		for _, it := range t.menuItems() {
			v := it.(dbus.Variant)
			id := v.Value.([]any)[0].(int32)
			if len(want) == 0 || want[id] {
				out = append(out, []any{id, props(v)})
			}
		}
		return "a(ia{sv})", []any{out}, nil
	case menuIface + ".GetProperty":
		if len(m.Body) == 2 {
			for _, it := range t.menuItems() {
				v := it.(dbus.Variant)
				if v.Value.([]any)[0].(int32) == m.Body[0].(int32) {
					if p, ok := props(v)[m.Body[1].(string)]; ok {
						return "v", []any{p}, nil
					}
				}
			}
		}
		return "", nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.InvalidArgs", Msg: "no such item or property"}
	case menuIface + ".Event":
		if len(m.Body) >= 2 && m.Body[1] == "clicked" {
			t.clicked(m.Body[0].(int32))
		}
		return "", nil, nil
	case menuIface + ".EventGroup":
		if len(m.Body) == 1 {
			for _, e := range m.Body[0].([]any) {
				ev := e.([]any)
				if len(ev) >= 2 && ev[1] == "clicked" {
					t.clicked(ev[0].(int32))
				}
			}
		}
		return "ai", []any{[]int32{}}, nil
	case menuIface + ".AboutToShow":
		return "b", []any{false}, nil
	case menuIface + ".AboutToShowGroup":
		return "aiai", []any{[]int32{}, []int32{}}, nil
	}
	return "", nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod", Msg: m.Interface + "." + m.Member}
}

func menuProps() map[string]dbus.Variant {
	return map[string]dbus.Variant{
		"Version":       {Sig: "u", Value: uint32(3)},
		"TextDirection": {Sig: "s", Value: "ltr"},
		"Status":        {Sig: "s", Value: "normal"},
		"IconThemePath": {Sig: "as", Value: []string{}},
	}
}

func (t *tray) clicked(id int32) {
	switch id {
	case idToggle:
		t.run(t.toggle)
	case idSignIn:
		t.run(t.signIn)
	case idCopy:
		t.mu.Lock()
		ip := t.st.OverlayIP
		t.mu.Unlock()
		if !setClipboard(ip) {
			t.notify("Your pqmesh address: " + ip)
		}
	case idQuit:
		go func() { time.Sleep(200 * time.Millisecond); os.Exit(0) }()
	}
}

func (t *tray) run(f func() error) {
	t.mu.Lock()
	if t.busy {
		t.mu.Unlock()
		return
	}
	t.busy = true
	t.mu.Unlock()
	go func() {
		if err := f(); err != nil {
			t.notify(err.Error())
		}
		t.mu.Lock()
		t.busy = false
		t.mu.Unlock()
	}()
}

func (t *tray) toggle() error {
	c, err := localapi.Dial("")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	t.mu.Lock()
	down := t.st.State == localapi.Disconnected
	t.mu.Unlock()
	if down {
		return c.Connect(ctx)
	}
	return c.Disconnect(ctx)
}

// signIn enrols with a copied token or link, else the stored link, else
// asks for one in a dialog (zenity or kdialog) when there is one.
func (t *tray) signIn() error {
	c, err := localapi.Dial("")
	if err != nil {
		return err
	}
	text := clipboard()
	t.mu.Lock()
	stored := t.st.LoginLink != ""
	t.mu.Unlock()
	if !strings.HasPrefix(text, "pqj1.") && !join.IsLink(text) && !stored {
		text = ask()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch {
	case strings.HasPrefix(text, "pqj1."):
		if err := c.Join(ctx, text, ""); err != nil {
			return fmt.Errorf("could not join with that token: %w", err)
		}
		setClipboard("") // the token is secret
		t.notify("Joined; connecting")
		return nil
	case join.IsLink(text) || stored:
		link := text
		if !join.IsLink(link) {
			link = ""
		}
		u, err := c.Login(ctx, link, "")
		if err != nil {
			return fmt.Errorf("could not start the sign-in: %w", err)
		}
		_ = exec.Command("xdg-open", u).Start()
		t.notify("Finish signing in in your browser")
		return nil
	}
	return errors.New("copy the join token or sign-in link your administrator sent you (pqj1.… or pqml1.…), then choose Sign in again")
}

func (t *tray) notify(body string) {
	if t.conn == nil {
		return
	}
	go func() {
		_, _ = t.conn.Call("org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
			"Notify", "susssasa{sv}i", "pqmesh", uint32(0), "network-vpn", "pqmesh", body, []string{}, map[string]dbus.Variant{}, int32(6000))
	}()
}

// clipboard reads the clipboard with whatever tool the desktop has.
func clipboard() string {
	for _, c := range [][]string{{"wl-paste", "--no-newline"}, {"xclip", "-o", "-selection", "clipboard"}, {"xsel", "--clipboard", "--output"}} {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		if out, err := exec.Command(c[0], c[1:]...).Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return ""
}

func setClipboard(s string) bool {
	for _, c := range [][]string{{"wl-copy"}, {"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"}} {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Stdin = strings.NewReader(s)
		if cmd.Run() == nil {
			return true
		}
	}
	return false
}

// ask shows a paste box when no clipboard tool found a token.
func ask() string {
	const prompt = "Paste the join token or sign-in link from your administrator:"
	for _, c := range [][]string{{"zenity", "--entry", "--title=pqmesh", "--text=" + prompt, "--width=520"}, {"kdialog", "--title", "pqmesh", "--inputbox", prompt}} {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		out, _ := exec.Command(c[0], c[1:]...).Output()
		return strings.TrimSpace(string(out))
	}
	return ""
}

// circle draws a round status light as ARGB32, big-endian (the
// StatusNotifierItem pixmap format).
func circle(size int, c [3]byte) []byte {
	b := make([]byte, 0, size*size*4)
	ctr := float64(size) / 2
	outer, ring := ctr-0.5, ctr-0.5-math.Max(1, float64(size)/12)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			d := math.Hypot(float64(x)+0.5-ctr, float64(y)+0.5-ctr)
			a := math.Max(0, math.Min(1, outer-d+0.5))
			shade := 1.0
			if d > ring {
				shade = 0.65
			}
			b = append(b, byte(a*255), byte(float64(c[0])*shade), byte(float64(c[1])*shade), byte(float64(c[2])*shade))
		}
	}
	return b
}

func introspect(p dbus.ObjectPath) string {
	const head = `<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd"><node>`
	const std = `<interface name="org.freedesktop.DBus.Properties"><method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method><method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method></interface><interface name="org.freedesktop.DBus.Introspectable"><method name="Introspect"><arg type="s" direction="out"/></method></interface>`
	if p == menuPath {
		return head + std + `<interface name="com.canonical.dbusmenu"><method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/><arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method><method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/></method><method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/></method><method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method><signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal><property name="Version" type="u" access="read"/></interface></node>`
	}
	return head + std + `<interface name="org.kde.StatusNotifierItem"><property name="Category" type="s" access="read"/><property name="Id" type="s" access="read"/><property name="Title" type="s" access="read"/><property name="Status" type="s" access="read"/><property name="IconPixmap" type="a(iiay)" access="read"/><property name="ToolTip" type="(sa(iiay)ss)" access="read"/><property name="ItemIsMenu" type="b" access="read"/><property name="Menu" type="o" access="read"/><method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><signal name="NewIcon"/><signal name="NewToolTip"/><signal name="NewStatus"><arg type="s"/></signal></interface></node>`
}
