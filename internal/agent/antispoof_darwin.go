// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// pfAnchor sits under com.apple/, which the stock /etc/pf.conf evaluates
// ("anchor com.apple/*"), so pqmesh needs no edit of a system file.
const pfAnchor = "com.apple/250.pqmesh"

// EnsureAntiSpoof drops packets that claim an overlay source address but did
// not come out of a tunnel. With userspace ESP (kernel-libipsec) decrypted
// packets arrive on a utun interface; a packet from the overlay range on any
// other interface (lo0 aside: this Mac talking to itself) is a spoof. The
// interfaces are named one by one, not as a group, and the rules follow the
// interface list (a new USB adapter is covered at the next check). It
// reports whether the rules had to be (re)loaded. pf is enabled if it is off.
func EnsureAntiSpoof(overlay netip.Prefix) (bool, error) {
	if !overlay.IsValid() {
		return false, nil
	}
	out, err := exec.Command("ifconfig", "-l").Output()
	if err != nil {
		return false, fmt.Errorf("ifconfig -l: %v", err)
	}
	var ifs []string
	for _, f := range strings.Fields(string(out)) {
		if !strings.HasPrefix(f, "lo") && !strings.HasPrefix(f, "utun") {
			ifs = append(ifs, f)
		}
	}
	if len(ifs) == 0 {
		return false, nil
	}
	loaded, _ := exec.Command("pfctl", "-a", pfAnchor, "-s", "rules").Output()
	ok := true
	for _, f := range ifs {
		if !strings.Contains(string(loaded), "block drop in quick on "+f+" inet from "+overlay.String()+" to any") {
			ok = false
			break
		}
	}
	if ok {
		return false, ensurePFEnabled()
	}
	rules := fmt.Sprintf("block drop in quick on { %s } inet from %s to any\n", strings.Join(ifs, " "), overlay)
	cmd := exec.Command("pfctl", "-q", "-a", pfAnchor, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return false, fmt.Errorf("pfctl -a %s: %v: %s", pfAnchor, err, strings.TrimSpace(string(out)))
	}
	return true, ensurePFEnabled()
}

func ensurePFEnabled() error {
	out, _ := exec.Command("pfctl", "-s", "info").CombinedOutput()
	if strings.Contains(string(out), "Status: Enabled") {
		return nil
	}
	// -E takes a reference on pf, so it stays on while pqmesh needs it
	if out, err := exec.Command("pfctl", "-E").CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl -E: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RemoveAntiSpoof flushes pqmesh's pf rules (uninstall).
func RemoveAntiSpoof() error {
	return exec.Command("pfctl", "-q", "-a", pfAnchor, "-F", "all").Run()
}

// EnsureRouter: subnet routing is implemented on Linux (and the Docker
// image); a Mac is a client.
func EnsureRouter(m *netmap.NetMap) (bool, error) {
	if len(m.Self.Routes) > 0 {
		return false, fmt.Errorf("this node is set to route %v, but subnet routing is only implemented on Linux", m.Self.Routes)
	}
	return false, nil
}
