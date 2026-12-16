// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build linux

package agent

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/iptables"
)

// AntiSpoofRule is the iptables raw-table rule that makes overlay source
// addresses trustworthy with userspace ESP: packets claiming an overlay
// source are only accepted from the libipsec TUN device (ipsec0). Packets
// from this host's own addresses (the node talking to itself over lo, e.g.
// the control node's agent polling its own API) are exempt; the kernel
// already drops packets arriving from outside with a local source address.
func AntiSpoofRule(overlay netip.Prefix) []string {
	return []string{"-s", overlay.String(), "!", "-i", "ipsec0", "-m", "addrtype", "!", "--src-type", "LOCAL", "-j", "DROP"}
}

// EnsureAntiSpoof installs the rule if it is missing (e.g. after an
// appliance firewall reload). It returns true if it had to (re)install it.
func EnsureAntiSpoof(overlay netip.Prefix) (bool, error) {
	if !overlay.IsValid() {
		return false, fmt.Errorf("netmap has no overlay CIDR")
	}
	ipt, err := iptables.For("raw")
	if err != nil {
		return false, fmt.Errorf("%v: install the nftables-backed iptables (Fedora/RHEL: dnf install iptables-nft) or load the iptable_raw kernel module", err)
	}
	rule := AntiSpoofRule(overlay)
	check := append([]string{"-t", "raw", "-C", "PREROUTING"}, rule...)
	if err := exec.Command(ipt, check...).Run(); err == nil {
		return false, nil
	}
	add := append([]string{"-t", "raw", "-I", "PREROUTING", "1"}, rule...)
	if out, err := exec.Command(ipt, add...).CombinedOutput(); err != nil {
		return false, fmt.Errorf("%s %s: %v: %s", ipt, strings.Join(add, " "), err, out)
	}
	return true, nil
}
