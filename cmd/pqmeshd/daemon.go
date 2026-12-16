// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/agent"
	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/localapi"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
	"github.com/bstinchcomb1/pqmesh/internal/version"
)

// daemon holds the running agent's state for the main loop, the heal loop
// and the local API (CLI, tray and menu-bar apps).
type daemon struct {
	a      *agent.Agent
	dir    string
	nmPath string
	tool   ossl.Tool
	log    *slog.Logger
	login  loginFlow // browser sign-in (login.go)

	mu       sync.Mutex
	m        *netmap.NetMap // nil until enrolled
	down     bool           // the user disconnected (kept across restarts)
	lastErr  string
	enrolled chan struct{} // closed once there is a netmap
	once     sync.Once
}

func newDaemon(a *agent.Agent, dir, nmPath string, log *slog.Logger) *daemon {
	d := &daemon{a: a, dir: dir, nmPath: nmPath, tool: ossl.Default(), log: log, enrolled: make(chan struct{})}
	if m, err := netmap.Load(nmPath); err == nil {
		d.setNetmap(m)
	}
	_, err := os.Stat(d.downPath())
	d.down = err == nil
	return d
}

func (d *daemon) downPath() string { return filepath.Join(d.dir, "disconnected") }

func (d *daemon) netmap() *netmap.NetMap {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m
}

func (d *daemon) setNetmap(m *netmap.NetMap) {
	d.mu.Lock()
	d.m = m
	d.mu.Unlock()
	d.once.Do(func() { close(d.enrolled) })
}

func (d *daemon) isDown() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.down
}

func (d *daemon) setErr(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err == nil {
		d.lastErr = ""
	} else {
		d.lastErr = err.Error()
	}
}

// waitEnrolled returns the netmap once the device is enrolled: already, by
// the local API (join, sign-in), or by `pqmeshd join` writing the file.
func (d *daemon) waitEnrolled(ctx context.Context) *netmap.NetMap {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		if m := d.netmap(); m != nil {
			return m
		}
		select {
		case <-ctx.Done():
			return nil
		case <-d.enrolled:
		case <-t.C:
			if m, err := netmap.Load(d.nmPath); err == nil {
				d.setNetmap(m)
			}
		}
	}
}

// Status implements localapi.Backend.
func (d *daemon) Status(ctx context.Context) localapi.Status {
	m := d.netmap()
	d.mu.Lock()
	st := localapi.Status{Version: version.Version, Error: d.lastErr, Login: d.login.info()}
	down := d.down
	d.mu.Unlock()
	if m == nil {
		st.State = localapi.NeedsLogin
		// a sign-in link the installer left (or an earlier sign-in used):
		// the tray's "Sign in" reuses it
		if b, err := os.ReadFile(d.linkPath()); err == nil {
			st.LoginLink = strings.TrimSpace(string(b))
		}
		return st
	}
	st.Name, st.OverlayIP = m.Self.Name, m.Self.OverlayIP.String()
	for _, dn := range m.DNS {
		st.DNS = append(st.DNS, dn.Domain)
	}
	if down {
		st.State = localapi.Disconnected
		return st
	}
	peers, err := d.a.Status(m)
	if err != nil {
		st.State = localapi.Starting
		if st.Error == "" {
			st.Error = "waiting for the IKE daemon (charon): " + err.Error()
		}
		return st
	}
	st.State = localapi.Connected
	routes := map[string]bool{}
	for i, p := range peers {
		lp := localapi.Peer{Name: p.Name, OverlayIP: p.Overlay, State: p.State, Endpoint: p.Endpoint, Algorithms: p.Algorithms}
		if p.Established > 0 {
			lp.Since = time.Now().Add(-p.Established).UTC().Format(time.RFC3339)
		}
		if i < len(m.Peers) {
			for _, r := range m.Peers[i].Routes {
				lp.Routes = append(lp.Routes, r.String())
				routes[r.String()] = true
			}
		}
		if p.Overlay == m.ControlOverlayIP.String() && p.State == "established" {
			st.ControlUp = true
		}
		st.Peers = append(st.Peers, lp)
	}
	for r := range routes {
		st.Routes = append(st.Routes, r)
	}
	return st
}

// Connect implements localapi.Backend.
func (d *daemon) Connect(ctx context.Context) error {
	m := d.netmap()
	if m == nil {
		return errors.New("this device is not enrolled yet: sign in or join with a token")
	}
	_ = os.Remove(d.downPath())
	d.mu.Lock()
	d.down = false
	d.mu.Unlock()
	if err := d.a.Apply(m); err != nil {
		d.setErr(err)
		return err
	}
	d.setErr(nil)
	d.log.Info("connected (local API)")
	return agent.EnsureOverlay(m)
}

// Disconnect implements localapi.Backend: every pqmesh tunnel is closed and
// nothing is dialled or accepted until Connect. Routes to networks behind
// subnet routers and split-DNS rules are removed; the overlay range itself
// stays routed nowhere (fail closed).
func (d *daemon) Disconnect(ctx context.Context) error {
	m := d.netmap()
	if m == nil {
		return errors.New("this device is not enrolled")
	}
	if err := os.WriteFile(d.downPath(), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return err
	}
	d.mu.Lock()
	d.down = true
	d.mu.Unlock()
	if err := d.a.Disconnect(); err != nil {
		return err
	}
	off := *m
	off.Peers, off.DNS = nil, nil
	if err := agent.EnsureOverlay(&off); err != nil {
		d.log.Warn("overlay routes while disconnected", "err", err)
	}
	d.log.Info("disconnected (local API)")
	return nil
}

// Join implements localapi.Backend.
func (d *daemon) Join(ctx context.Context, token, name string) error {
	if d.netmap() != nil {
		return errors.New("this device is already enrolled")
	}
	if name == "" {
		name = join.DefaultName()
	}
	tok, err := join.Parse(token)
	if err != nil {
		return err
	}
	m, err := join.Join(ctx, d.tool, tok, name, d.dir)
	if err != nil {
		d.setErr(err)
		return err
	}
	d.setErr(nil)
	d.log.Info("enrolled with a join token", "name", m.Self.Name, "overlay", m.Self.OverlayIP.String())
	d.setNetmap(m)
	return nil
}
