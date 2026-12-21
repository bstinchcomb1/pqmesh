// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !windows

package agent

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// InstallAdapter is only needed on Windows.
func InstallAdapter() error { return errors.New("install-adapter is for Windows") }

// EnsureOverlay assigns the node's overlay address to a local interface (so
// it can be a traffic-selector source address) and makes the overlay range
// fail closed: a packet for an overlay address with no tunnel (peer not yet
// in the netmap, SA down) hits an unreachable route instead of leaking to the
// underlay default route in plaintext. Routes to real peers live in charon's
// table 220, which is consulted first.
func EnsureOverlay(m *netmap.NetMap) error {
	ip := m.Self.OverlayIP
	var cmds [][]string
	switch runtime.GOOS {
	case "linux":
		cmds = [][]string{{"ip", "addr", "replace", fmt.Sprintf("%s/%d", ip, ip.BitLen()), "dev", "lo"}}
		if m.OverlayCIDR.IsValid() {
			cmds = append(cmds, []string{"ip", "route", "replace", "unreachable", m.OverlayCIDR.String()})
		}
	case "darwin":
		cmds = [][]string{{"ifconfig", "lo0", "alias", fmt.Sprintf("%s/%d", ip, ip.BitLen())}}
		if m.OverlayCIDR.IsValid() {
			cmds = append(cmds, []string{"route", "-q", "-n", "add", "-net", m.OverlayCIDR.String(), "127.0.0.1", "-reject"})
		}
	default:
		return fmt.Errorf("overlay address assignment is not implemented on %s yet (see docs/PLATFORMS.md)", runtime.GOOS)
	}
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			if runtime.GOOS == "darwin" && strings.Contains(string(out), "File exists") {
				continue
			}
			return fmt.Errorf("%s: %v: %s", strings.Join(c, " "), err, out)
		}
	}
	if runtime.GOOS == "linux" {
		if err := ensurePortRoutes(m); err != nil {
			return err
		}
	}
	// split DNS follows the netmap (and goes away on disconnect, which
	// passes a netmap without DNS)
	return ensureDNS(m)
}
