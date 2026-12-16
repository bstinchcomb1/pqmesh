// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/iptables"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// RouterComment tags the iptables rules a subnet router installs, so the agent
// can find and remove its own rules when a route is withdrawn.
const RouterComment = "pqmesh-route"

// routerRule is one iptables rule: table, chain and match/target arguments.
type routerRule struct {
	table, chain string
	args         []string
}

// RouterRules returns the rules that make this node a subnet router for its
// routes: forward overlay traffic into each routed network and its replies
// back, and masquerade it, so hosts on the network answer the router and need
// no route back to the overlay. Which overlay addresses may use which part of
// a route is enforced by the IPsec traffic selectors (only granted traffic is
// decrypted at all); these rules only open the path.
func RouterRules(m *netmap.NetMap) []routerRule {
	if !m.OverlayCIDR.IsValid() {
		return nil
	}
	ov := m.OverlayCIDR.String()
	tag := []string{"-m", "comment", "--comment", RouterComment}
	var out []routerRule
	for _, r := range m.Self.Routes {
		if r.Addr().Is4() != m.OverlayCIDR.Addr().Is4() {
			continue
		}
		n := r.String()
		out = append(out,
			routerRule{"filter", "FORWARD", append([]string{"-s", ov, "-d", n}, append(tag, "-j", "ACCEPT")...)},
			routerRule{"filter", "FORWARD", append([]string{"-s", n, "-d", ov, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"}, append(tag, "-j", "ACCEPT")...)},
			routerRule{"nat", "POSTROUTING", append([]string{"-s", ov, "-d", n}, append(tag, "-j", "MASQUERADE")...)},
		)
	}
	return out
}

// EnsureRouter makes the host forward and masquerade traffic for this node's
// routes, and removes the rules of routes it no longer has. It returns true
// if it changed anything.
func EnsureRouter(m *netmap.NetMap) (bool, error) {
	want := RouterRules(m)
	changed := false
	if len(want) > 0 {
		const fwd = "/proc/sys/net/ipv4/ip_forward"
		if b, err := os.ReadFile(fwd); err == nil && strings.TrimSpace(string(b)) != "1" {
			if err := os.WriteFile(fwd, []byte("1\n"), 0o644); err != nil {
				return false, fmt.Errorf("this node routes %v but IP forwarding is off and cannot be turned on here (%v): set net.ipv4.ip_forward=1 on the host", m.Self.Routes, err)
			}
			changed = true
		}
	}
	for _, r := range want {
		ipt, err := iptables.For(r.table)
		if err != nil {
			return changed, err
		}
		if exec.Command(ipt, append([]string{"-t", r.table, "-C", r.chain}, r.args...)...).Run() == nil {
			continue
		}
		// first in the chain: ahead of a DROP policy's rules (Docker, appliances)
		add := append([]string{"-t", r.table, "-I", r.chain, "1"}, r.args...)
		if out, err := exec.Command(ipt, add...).CombinedOutput(); err != nil {
			return changed, fmt.Errorf("%s %s: %v: %s", ipt, strings.Join(add, " "), err, out)
		}
		changed = true
	}
	// A tagged rule is current if it is between the overlay and a route this
	// node still has (iptables prints rules in its own canonical form, so they
	// are matched by their networks, not their text).
	current := map[string]bool{}
	for _, r := range m.Self.Routes {
		current[r.String()] = true
	}
	ov := m.OverlayCIDR.String()
	// withdraw rules of routes this node no longer has
	for _, tc := range [][2]string{{"filter", "FORWARD"}, {"nat", "POSTROUTING"}} {
		ipt, err := iptables.For(tc[0])
		if err != nil {
			if len(want) == 0 {
				return changed, nil // no usable iptables here and nothing to route
			}
			return changed, err
		}
		out, err := exec.Command(ipt, "-t", tc[0], "-S", tc[1]).Output()
		if err != nil {
			return changed, fmt.Errorf("%s -t %s -S %s: %v", ipt, tc[0], tc[1], err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(line, "-A "+tc[1]+" ") || !strings.Contains(line, RouterComment) {
				continue
			}
			args := strings.Fields(strings.TrimPrefix(line, "-A "+tc[1]+" "))
			var src, dst string
			for i := 0; i+1 < len(args); i++ {
				args[i] = strings.Trim(args[i], `"`)
				switch args[i] {
				case "-s":
					src = args[i+1]
				case "-d":
					dst = args[i+1]
				}
			}
			args[len(args)-1] = strings.Trim(args[len(args)-1], `"`)
			if (src == ov && current[dst]) || (dst == ov && current[src]) {
				continue
			}
			del := append([]string{"-t", tc[0], "-D", tc[1]}, args...)
			if out, err := exec.Command(ipt, del...).CombinedOutput(); err != nil {
				return changed, fmt.Errorf("%s %s: %v: %s", ipt, strings.Join(del, " "), err, out)
			}
			changed = true
		}
	}
	return changed, nil
}
