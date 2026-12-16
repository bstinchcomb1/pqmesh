// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// Split DNS on Linux, through systemd-resolved: the netmap's domains are
// sent to their servers over the mesh, everything else as before. resolved
// keeps DNS settings per network link and ignores a link without an address
// or a carrier, so the settings sit on a link "pqmesh0" (dummy, or a veth
// pair where the kernel has no dummy driver) that carries the overlay address
// (/32, besides the one on lo). Without resolved there is no split
// DNS (logged once per change); the tunnels work regardless.
const dnsLink = "pqmesh0"

var dnsState struct {
	sync.Mutex
	key  string
	when time.Time
}

// resolved forgets per-link settings when it restarts: re-apply now and then
const dnsRefresh = time.Minute

func runCmd(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ensureDNS(m *netmap.NetMap) error {
	var servers, domains []string
	seen := map[string]bool{}
	for _, d := range m.DNS {
		domains = append(domains, "~"+d.Domain)
		for _, s := range d.Servers {
			if !seen[s.String()] {
				seen[s.String()] = true
				servers = append(servers, s.String())
			}
		}
	}
	key := m.Self.OverlayIP.String() + "|" + strings.Join(servers, ",") + "|" + strings.Join(domains, ",")
	dnsState.Lock()
	defer dnsState.Unlock()
	if key == dnsState.key && time.Since(dnsState.when) < dnsRefresh {
		return nil
	}
	_, haveLink := exec.Command("ip", "link", "show", "dev", dnsLink).Output()
	if len(domains) == 0 {
		if haveLink == nil {
			_ = exec.Command("resolvectl", "revert", dnsLink).Run()
			_ = exec.Command("ip", "link", "del", dnsLink).Run()
		}
		dnsState.key, dnsState.when = key, time.Now()
		return nil
	}
	if _, err := exec.LookPath("resolvectl"); err != nil {
		dnsState.key, dnsState.when = key, time.Now()
		return errors.New("split DNS needs systemd-resolved (resolvectl not found); the mesh works, internal names will not resolve")
	}
	if haveLink != nil {
		// a dummy link; kernels without the dummy driver (some minimal cloud
		// and VM kernels) get a veth pair instead: both carry an address and
		// a carrier, which is all resolved needs
		if err := runCmd("ip", "link", "add", dnsLink, "type", "dummy"); err != nil {
			if err2 := runCmd("ip", "link", "add", dnsLink, "type", "veth", "peer", "name", dnsLink+"p"); err2 != nil {
				return fmt.Errorf("split DNS: no link for resolved: %v; %v", err, err2)
			}
			_ = exec.Command("ip", "link", "set", dnsLink+"p", "up").Run()
		}
	}
	steps := [][]string{
		{"ip", "addr", "replace", fmt.Sprintf("%s/%d", m.Self.OverlayIP, m.Self.OverlayIP.BitLen()), "dev", dnsLink},
		{"ip", "link", "set", dnsLink, "up"},
		append([]string{"resolvectl", "dns", dnsLink}, servers...),
		append([]string{"resolvectl", "domain", dnsLink}, domains...),
	}
	for _, s := range steps {
		if err := runCmd(s[0], s[1:]...); err != nil {
			return fmt.Errorf("split DNS: %w", err)
		}
	}
	// only these domains, never the default route for DNS (older resolved
	// does not know the setting; routing-only domains already imply it)
	_ = exec.Command("resolvectl", "default-route", dnsLink, "false").Run()
	dnsState.key, dnsState.when = key, time.Now()
	return nil
}
