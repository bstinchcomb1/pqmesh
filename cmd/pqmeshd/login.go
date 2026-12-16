// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/localapi"
)

// loginFlow is a browser sign-in in progress.
type loginFlow struct {
	mu      sync.Mutex
	cur     *localapi.LoginInfo
	pending *join.LoginPending
}

func (l *loginFlow) info() *localapi.LoginInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cur == nil {
		return nil
	}
	c := *l.cur
	return &c
}

func (d *daemon) linkPath() string { return filepath.Join(d.dir, "login-link") }

// Login implements localapi.Backend: it starts a browser sign-in and returns
// the URL for the tray app or CLI to open (the agent runs as a service and
// cannot open the person's browser). The link is remembered, so it is pasted
// once.
func (d *daemon) Login(ctx context.Context, link, name string) (string, error) {
	if d.netmap() != nil {
		return "", errors.New("this device is already enrolled")
	}
	if link == "" {
		b, err := os.ReadFile(d.linkPath())
		if err != nil {
			return "", errors.New("paste the sign-in link from your administrator")
		}
		link = string(b)
	}
	l, err := join.ParseLink(link)
	if err != nil {
		return "", err
	}
	if name == "" {
		name = join.DefaultName()
	}
	d.login.mu.Lock()
	defer d.login.mu.Unlock()
	if d.login.cur != nil { // one sign-in at a time: hand out the same URL
		return d.login.cur.URL, nil
	}
	p, err := join.StartLogin(context.Background(), d.tool, l, name, d.dir, join.LoginOptions{})
	if err != nil {
		d.setErr(err)
		return "", err
	}
	_ = os.WriteFile(d.linkPath(), []byte(strings.TrimSpace(link)+"\n"), 0o600)
	d.login.cur = &localapi.LoginInfo{URL: p.URL, Started: time.Now().UTC().Format(time.RFC3339)}
	d.login.pending = p
	go func() {
		m, err := p.Wait(context.Background())
		d.login.mu.Lock()
		d.login.cur, d.login.pending = nil, nil
		d.login.mu.Unlock()
		if err != nil {
			d.setErr(err)
			d.log.Warn("browser sign-in failed", "err", err)
			return
		}
		d.setErr(nil)
		d.log.Info("enrolled by browser sign-in", "name", m.Self.Name, "overlay", m.Self.OverlayIP.String())
		d.setNetmap(m)
	}()
	d.log.Info("browser sign-in started", "name", name)
	return p.URL, nil
}

// openBrowser opens url in the person's browser, best effort. It does not
// try as root on Linux (that would be root's browser, if any).
func openBrowser(url string) bool {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		// explorer hands the URL to the signed-in user's shell, so the
		// browser is not elevated even when we are (the installer)
		cmd = exec.Command("explorer.exe", url)
	default:
		if os.Geteuid() == 0 || (os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "") {
			return false
		}
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start() == nil
}
