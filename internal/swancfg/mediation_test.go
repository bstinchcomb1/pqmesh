// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package swancfg

import (
	"net/netip"
	"testing"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// natMap: node-a (self) and node-b are both behind NAT (private endpoints
// only), node-c has a public address, the control node has a public address.
func natMap() *netmap.NetMap {
	n := func(name, ip string, eps ...string) netmap.Node {
		return netmap.Node{Name: name, OverlayIP: netip.MustParseAddr(ip), Subject: "O=pqmesh, CN=" + name,
			Endpoints: eps, Mediation: true}
	}
	self := n("node-a", "100.96.0.2", "192.168.1.20:4500")
	self.CertPEM = "CERT"
	return &netmap.NetMap{
		Self:             self,
		CAPEM:            "CA",
		ControlOverlayIP: netip.MustParseAddr("100.96.0.1"),
		Peers: []netmap.Node{
			n("node-b", "100.96.0.3", "10.0.0.5", "100.72.1.9"), // LAN and carrier-grade NAT
			n("node-c", "100.96.0.4", "203.0.113.9:4500"),
			n("control", "100.96.0.1", "198.51.100.1"),
		},
	}
}

func peer(m *netmap.NetMap, name string) netmap.Node {
	for _, p := range m.Peers {
		if p.Name == name {
			return p
		}
	}
	panic(name)
}

func TestPublic(t *testing.T) {
	for e, want := range map[string]bool{
		"203.0.113.9": true, "203.0.113.9:4500": true, "[2001:db8::1]:4500": true, "vpn.example.com": true,
		"10.1.2.3": false, "192.168.1.1:4500": false, "172.16.0.1": false, "100.64.0.1": false,
		"100.96.0.2": false, "fd00::1": false, "fe80::1": false, "127.0.0.1": false,
	} {
		if got := public(e); got != want {
			t.Errorf("public(%q) = %v, want %v", e, got, want)
		}
	}
}

func TestMediated(t *testing.T) {
	m, o := natMap(), Options{Mediation: true}
	if !Mediated(m, peer(m, "node-b"), o) {
		t.Error("two nodes behind NAT: not mediated")
	}
	if Mediated(m, peer(m, "node-c"), o) {
		t.Error("peer with a public address: mediated (should be dialled directly)")
	}
	if Mediated(m, peer(m, "control"), o) {
		t.Error("the control node: mediated")
	}
	// every one of these switches it off
	for name, f := range map[string]func(m *netmap.NetMap, o *Options){
		"no local support":       func(m *netmap.NetMap, o *Options) { o.Mediation = false },
		"self not reported":      func(m *netmap.NetMap, o *Options) { m.Self.Mediation = false },
		"peer without it":        func(m *netmap.NetMap, o *Options) { m.Peers[0].Mediation = false },
		"control without it":     func(m *netmap.NetMap, o *Options) { m.Peers[2].Mediation = false },
		"self public":            func(m *netmap.NetMap, o *Options) { m.Self.Endpoints = []string{"203.0.113.50"} },
		"peer reachable by name": func(m *netmap.NetMap, o *Options) { m.Peers[0].Endpoints = []string{"b.example.net"} },
	} {
		m, o := natMap(), Options{Mediation: true}
		f(m, &o)
		if Mediated(m, peer(m, "node-b"), o) {
			t.Errorf("%s: still mediated", name)
		}
	}
}

func TestMediatedConns(t *testing.T) {
	m, o := natMap(), Options{Mediation: true}
	conns := Conns(m, o)
	med := conns[MediationConnName("control")]
	if med == nil {
		t.Fatalf("no mediation connection with the control node: %v", keys(conns))
	}
	if med.Str("mediation") != "yes" || med.Sub("children") != nil || med.Str("keyingtries") != "0" {
		t.Errorf("mediation conn: mediation=%q children=%v keyingtries=%q", med.Str("mediation"), med.Sub("children"), med.Str("keyingtries"))
	}
	if med.Sub("remote-1").Str("id") != "O=pqmesh, CN=control" {
		t.Errorf("mediation conn remote id %q", med.Sub("remote-1").Str("id"))
	}
	b := conns[ConnName("node-b")]
	if b.Str("mediated_by") != MediationConnName("control") || b.Str("mediation_peer") != "O=pqmesh, CN=node-b" {
		t.Errorf("node-b: mediated_by=%q mediation_peer=%q", b.Str("mediated_by"), b.Str("mediation_peer"))
	}
	if c := conns[ConnName("node-c")]; c.Str("mediated_by") != "" {
		t.Errorf("node-c (public) mediated by %q", c.Str("mediated_by"))
	}
	// Windows: a mediated peer can be dialled, so it is kept up
	if !KeptUp(m, peer(m, "node-b"), Options{Mediation: true, NoTrap: true}) {
		t.Error("NoTrap: mediated peer not kept up")
	}
	// no mediated peer right now: still registered, for when a rule adds one
	m.Peers = m.Peers[1:]
	if _, ok := Conns(m, o)[MediationConnName("control")]; !ok {
		t.Error("device behind NAT not registered while it has no mediated peer")
	}
	// a device others can dial is never mediated, so it does not register
	m.Self.Endpoints = []string{"203.0.113.50"}
	if _, ok := Conns(m, o)[MediationConnName("control")]; ok {
		t.Error("mediation connection on a device with a public address")
	}
}

func TestMediationServerConns(t *testing.T) {
	m := natMap()
	// the control node's own netmap: every device is a peer
	ctl := peer(m, "control")
	ctl.CertPEM = "CERT"
	self := m.Self
	self.CertPEM = ""
	m.Self, m.Peers = ctl, []netmap.Node{self, peer(m, "node-b"), peer(m, "node-c")}
	m.Peers[2].Mediation = false
	conns := Conns(m, Options{Mediation: true})
	for _, n := range []string{"node-a", "node-b"} {
		c := conns[MediationConnName(n)]
		if c == nil {
			t.Fatalf("no mediation connection for %s: %v", n, keys(conns))
		}
		if c.Str("mediation") != "yes" || c.Str("keyingtries") != "" || c.Sub("remote-1").Str("id") != "O=pqmesh, CN="+n {
			t.Errorf("%s: mediation=%q keyingtries=%q remote id %q", n, c.Str("mediation"), c.Str("keyingtries"), c.Sub("remote-1").Str("id"))
		}
	}
	if _, ok := conns[MediationConnName("node-c")]; ok {
		t.Error("mediation connection for a device without the extension")
	}
	if c := conns[ConnName("node-a")]; c.Str("mediated_by") != "" {
		t.Error("the control node's own tunnels are mediated")
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
