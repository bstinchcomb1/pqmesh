// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// portRouteProto marks the agent's own routes (ip route ... proto 233), so it
// can tell them from charon's (table 220) and anybody else's.
const portRouteProto = "233"

// ensurePortRoutes keeps one route per peer in portRoutePeers, in the main
// table where it is more specific than the overlay's unreachable route, and
// removes the agent's routes for peers that no longer need one. Each points
// where the underlay route to the peer (or the control node, or the default
// route) points; the IPsec policy then encapsulates the packet.
func ensurePortRoutes(m *netmap.NetMap) error {
	want := map[netip.Addr]bool{}
	for _, a := range portRoutePeers(m) {
		want[a] = true
	}
	have, err := ourRoutes()
	if err != nil {
		return err
	}
	for _, a := range have {
		if !want[a] {
			if out, err := exec.Command("ip", "route", "del", a.String()+"/32", "proto", portRouteProto).CombinedOutput(); err != nil {
				return fmt.Errorf("ip route del %s: %v: %s", a, err, out)
			}
		}
	}
	for _, p := range m.SortedPeers() {
		if !want[p.OverlayIP] {
			continue
		}
		dev, via := underlayPath(m, p)
		if dev == "" {
			continue // no path to the peer at all: nothing to route through
		}
		args := []string{"route", "replace", p.OverlayIP.String() + "/32", "dev", dev}
		if via.IsValid() {
			args = append(args, "via", via.String())
		}
		args = append(args, "src", m.Self.OverlayIP.String(), "proto", portRouteProto)
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	return nil
}

func ourRoutes() ([]netip.Addr, error) {
	out, err := exec.Command("ip", "-j", "-4", "route", "show", "proto", portRouteProto).Output()
	if err != nil {
		return nil, fmt.Errorf("ip route show proto %s: %v", portRouteProto, err)
	}
	var rs []struct {
		Dst string `json:"dst"`
	}
	if len(strings.TrimSpace(string(out))) > 0 {
		if err := json.Unmarshal(out, &rs); err != nil {
			return nil, err
		}
	}
	var addrs []netip.Addr
	for _, r := range rs {
		if a, err := netip.ParseAddr(strings.TrimSuffix(r.Dst, "/32")); err == nil {
			addrs = append(addrs, a)
		}
	}
	return addrs, nil
}

// underlayPath is where packets to peer's underlay go: the route to its first
// endpoint, else to the control node's, else the default route.
func underlayPath(m *netmap.NetMap, peer netmap.Node) (string, netip.Addr) {
	var targets []string
	for _, n := range []netmap.Node{peer, controlNode(m)} {
		for _, e := range n.Endpoints {
			if ap, err := netip.ParseAddrPort(e); err == nil {
				targets = append(targets, ap.Addr().String())
			} else if a, err := netip.ParseAddr(e); err == nil {
				targets = append(targets, a.String())
			}
		}
	}
	for _, t := range targets {
		out, err := exec.Command("ip", "-j", "route", "get", t).Output()
		if err != nil {
			continue
		}
		var rs []struct {
			Dev     string `json:"dev"`
			Gateway string `json:"gateway"`
		}
		if json.Unmarshal(out, &rs) == nil && len(rs) > 0 && rs[0].Dev != "" && rs[0].Dev != "lo" {
			gw, _ := netip.ParseAddr(rs[0].Gateway)
			return rs[0].Dev, gw
		}
	}
	out, err := exec.Command("ip", "-j", "-4", "route", "show", "default").Output()
	if err == nil {
		var rs []struct {
			Dev     string `json:"dev"`
			Gateway string `json:"gateway"`
		}
		if json.Unmarshal(out, &rs) == nil && len(rs) > 0 {
			gw, _ := netip.ParseAddr(rs[0].Gateway)
			return rs[0].Dev, gw
		}
	}
	return "", netip.Addr{}
}

func controlNode(m *netmap.NetMap) netmap.Node {
	for _, p := range m.Peers {
		if m.ControlOverlayIP.IsValid() && p.OverlayIP == m.ControlOverlayIP {
			return p
		}
	}
	return netmap.Node{}
}
