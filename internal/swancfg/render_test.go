// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package swancfg

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

func testMap() *netmap.NetMap {
	return &netmap.NetMap{
		Self:  netmap.Node{Name: "node-a", OverlayIP: netip.MustParseAddr("100.96.0.2"), Subject: "O=pqmesh, CN=node-a", CertPEM: "CERT"},
		CAPEM: "CA",
		Peers: []netmap.Node{
			{Name: "node-b", OverlayIP: netip.MustParseAddr("100.96.0.3"), Subject: "O=pqmesh, CN=node-b",
				Endpoints: []string{"198.51.100.7:4510"}, Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}},
			{Name: "control", OverlayIP: netip.MustParseAddr("100.96.0.1"), Subject: "O=pqmesh, CN=control"},
		},
	}
}

func TestConnUsesProfile(t *testing.T) {
	m := testMap()
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	conns := Conns(m, Options{})
	c := conns["pqmesh-node-b"]
	if c == nil {
		t.Fatal("missing conn")
	}
	if got := c.List("proposals"); len(got) != 1 || got[0] != cnsa2.IKEProposal {
		t.Fatalf("proposals %v", got)
	}
	if c.Str("rekey_time") != "0" || c.Str("remote_port") != "4510" || c.Str("local_port") != "4500" ||
		conns["pqmesh-control"].Str("remote_port") != "4500" {
		t.Fatalf("rekey_time=%s remote_port=%s", c.Str("rekey_time"), c.Str("remote_port"))
	}
	if c.Sub("remote-1").Str("auth") != "mldsa87-identity" {
		t.Fatal("remote auth constraint missing")
	}
	ch := c.Sub("children").Sub("mesh")
	if ch.List("esp_proposals")[0] != cnsa2.ESPProposal {
		t.Fatal("esp proposal")
	}
	if rts := ch.List("remote_ts"); len(rts) != 1 || rts[0] != "100.96.0.3/32" {
		t.Fatalf("mesh remote_ts %v", rts)
	}
	rt := c.Sub("children").Sub("routes-to")
	if l, r := rt.List("local_ts"), rt.List("remote_ts"); len(l) != 1 || l[0] != "100.96.0.2/32" || len(r) != 1 || r[0] != "10.20.0.0/24" {
		t.Fatalf("routes-to %v -> %v", l, r)
	}
	if got := conns["pqmesh-control"].List("remote_addrs"); got[0] != "%any" {
		t.Fatalf("endpoint-less peer should be responder-only, got %v", got)
	}
}

func TestSwanctlConfQuotesDNs(t *testing.T) {
	out := SwanctlConf(testMap(), Options{})
	if !strings.Contains(out, `id = "O=pqmesh, CN=node-b"`) {
		t.Fatalf("DN not quoted:\n%s", out)
	}
	if !strings.Contains(out, "proposals = "+cnsa2.IKEProposal) {
		t.Fatal("proposal missing")
	}
}

func TestValidateRejectsDuplicates(t *testing.T) {
	m := testMap()
	m.Peers[1].OverlayIP = m.Peers[0].OverlayIP
	if err := m.Validate(); err == nil {
		t.Fatal("expected duplicate overlay IP error")
	}
}

// The control node is always dialled and kept up (nodes behind CGNAT cannot
// be dialled back); --keep-up selectors add more; a peer with no endpoint
// cannot be dialled, so it never is.
func TestKeepUp(t *testing.T) {
	m := testMap()
	m.ControlOverlayIP = m.Peers[1].OverlayIP // "control"
	m.Peers[1].Endpoints = []string{"192.0.2.1"}
	child := func(c *vici.Message) *vici.Message {
		ch, _ := c.Get("children")
		mesh, _ := ch.(*vici.Message).Get("mesh")
		return mesh.(*vici.Message)
	}
	get := func(m *vici.Message, k string) string { v, _ := m.Get(k); s, _ := v.(string); return s }

	c := Conn(m, m.Peers[1], Options{})
	if ch := child(c); get(ch, "start_action") != "trap" || get(ch, "dpd_action") != "restart" ||
		get(ch, "close_action") != "start" || get(c, "keyingtries") != "0" {
		t.Fatalf("control peer not kept up: %v", ch)
	}
	if len(m.Peers) < 2 {
		t.Fatal("test map needs two peers")
	}
	other := m.Peers[0]
	other.Endpoints = []string{"192.0.2.9"}
	other.Tags = []string{"tag:server"}
	if ch := child(Conn(m, other, Options{})); get(ch, "start_action") != "trap" || get(ch, "dpd_action") != "trap" {
		t.Fatalf("ordinary peer should be on-demand: %v", ch)
	}
	// The keeping side re-authenticates first and so stays the IKE initiator.
	if a, b := get(c, "reauth_time"), get(Conn(m, other, Options{}), "reauth_time"); a != "4h" || b != "16200s" {
		t.Fatalf("reauth: kept-up %q, on-demand %q", a, b)
	}
	for _, sel := range []string{"*", other.Name, "tag:server"} {
		if !KeptUp(m, other, Options{KeepUp: []string{sel}}) {
			t.Fatalf("selector %q did not match", sel)
		}
	}
	other.Endpoints = nil
	if KeptUp(m, other, Options{KeepUp: []string{"*"}}) {
		t.Fatal("a peer with no endpoint cannot be dialled")
	}
	self := *m
	self.Self.OverlayIP = m.ControlOverlayIP // on the control node itself
	if KeptUp(&self, m.Peers[0], Options{}) {
		t.Fatal("control node must not dial everyone")
	}
}

// A peer is dialled at its known endpoint but accepted from any address: a
// node behind carrier-grade NAT arrives from the carrier's address.
func TestRemoteAddrsAcceptAnySource(t *testing.T) {
	m := testMap()
	got, port := remoteAddrs(m.Peers[0])
	if len(got) != 2 || got[0] != "198.51.100.7" || got[1] != "%any" || port != 4510 {
		t.Fatalf("remote addrs %v port %d", got, port)
	}
	if got, _ := remoteAddrs(m.Peers[1]); len(got) != 1 || got[0] != "%any" {
		t.Fatalf("no endpoint: %v", got)
	}
}

func TestPortChildren(t *testing.T) {
	m := testMap()
	m.Peers[0].Routes = nil
	m.Peers[0].Ports = &netmap.PortRules{To: []string{"tcp/22", "tcp/8000-8100", "icmp"}, From: []string{"udp/161"}}
	c := Conn(m, m.Peers[0], Options{})
	ch := c.Sub("children")
	self, peer := hostPrefix(m.Self.OverlayIP), hostPrefix(m.Peers[0].OverlayIP)
	want := map[string][2]string{
		"icmp":     {self + "[1]", peer + "[1]"},
		"to-tcp":   {self + "[6]", peer + "[6/22] " + peer + "[6/8000-8100]"},
		"from-udp": {self + "[17/161]", peer + "[17]"},
	}
	if got := strings.Join(ch.Keys(), ","); got != "icmp,to-tcp,from-udp,deny" {
		t.Fatalf("children %s", got)
	}
	for name, ts := range want {
		x := ch.Sub(name)
		if l, r := strings.Join(x.List("local_ts"), " "), strings.Join(x.List("remote_ts"), " "); l != ts[0] || r != ts[1] {
			t.Errorf("%s: %s <-> %s, want %s <-> %s", name, l, r, ts[0], ts[1])
		}
		if x.Str("esp_proposals") == "" && len(x.List("esp_proposals")) == 0 {
			t.Errorf("%s has no ESP proposals", name)
		}
	}
	if d := ch.Sub("deny"); d.Str("mode") != "drop" || d.Str("start_action") != "trap" {
		t.Fatalf("deny child %v", d.Keys())
	}
	if FirstChild(m, m.Peers[0]) != "icmp" || FirstChild(m, m.Peers[1]) != "mesh" {
		t.Fatal("FirstChild")
	}
	// the swanctl.conf rendering carries the numeric selectors
	if conf := SwanctlConf(m, Options{}); !strings.Contains(conf, "[6/8000-8100]") || !strings.Contains(conf, "mode = drop") {
		t.Fatalf("swanctl.conf:\n%s", conf)
	}
}

// Windows (kernel-wfp): no trap policies, every dialable peer kept up, no
// drop shunt; a peer nobody can dial is left to dial in.
func TestNoTrap(t *testing.T) {
	m := testMap()
	o := Options{NoTrap: true}
	b, ctl := m.Peers[0], m.Peers[1]
	if !KeptUp(m, b, o) || KeptUp(m, ctl, o) {
		t.Fatal("NoTrap: dialable peers kept up, endpoint-less ones not")
	}
	ch := Conn(m, b, o).Sub("children").Sub("mesh")
	if ch.Str("start_action") != "none" || ch.Str("dpd_action") != "restart" || ch.Str("close_action") != "start" {
		t.Fatalf("kept-up child: start=%s dpd=%s close=%s", ch.Str("start_action"), ch.Str("dpd_action"), ch.Str("close_action"))
	}
	// WFP cannot hold two SAs for one tunnel: no CHILD rekey, reauth instead
	if ch.Str("rekey_time") != "0" || ch.Str("rekey_packets") != "0" || ch.Str("life_time") != "2h" {
		t.Fatalf("NoTrap child rekeys: rekey_time=%s rekey_packets=%s life_time=%s", ch.Str("rekey_time"), ch.Str("rekey_packets"), ch.Str("life_time"))
	}
	if c := Conn(m, b, o); c.Str("reauth_time") != "45m" || c.Str("rekey_time") != "0" {
		t.Fatalf("NoTrap IKE: reauth_time=%s rekey_time=%s", c.Str("reauth_time"), c.Str("rekey_time"))
	}
	if Conn(m, b, Options{}).Sub("children").Sub("mesh").Str("rekey_time") != "1h" {
		t.Fatal("Linux children must still rekey hourly")
	}
	ch = Conn(m, ctl, o).Sub("children").Sub("mesh")
	if ch.Str("start_action") != "none" || ch.Str("dpd_action") != "clear" || ch.Str("close_action") != "none" {
		t.Fatalf("dial-in child: start=%s dpd=%s close=%s", ch.Str("start_action"), ch.Str("dpd_action"), ch.Str("close_action"))
	}
	b.Routes = nil
	b.Ports = &netmap.PortRules{To: []string{"tcp/443", "icmp"}}
	if got := strings.Join(Conn(m, b, o).Sub("children").Keys(), ","); got != "icmp,to-tcp" {
		t.Fatalf("children %s (no deny shunt expected)", got)
	}
	if got := strings.Join(ChildNames(m, b), ","); got != "icmp,to-tcp" {
		t.Fatalf("ChildNames %s", got)
	}
	for _, c := range Conn(m, b, o).Sub("children").Keys() {
		if Conn(m, b, o).Sub("children").Sub(c).Str("start_action") == "trap" {
			t.Fatalf("%s has a trap", c)
		}
	}
}

// Subnet routes get their own CHILD_SAs, so a rule that grants a network
// behind a router never also grants the router itself (NoDevice), and the
// router side only offers the part of its routes the peer may reach.
func TestRouteChildren(t *testing.T) {
	m := testMap()
	b := m.Peers[0] // routes 10.20.0.0/24 for us
	b.NoDevice = true
	got := ChildSpecs(m, b)
	if len(got) != 1 || got[0].Name != "routes-to" || strings.Join(got[0].Local, " ") != "100.96.0.2/32" ||
		strings.Join(got[0].Remote, " ") != "10.20.0.0/24" {
		t.Fatalf("client side: %+v", got)
	}
	// We are the router: the peer may reach 10.30.0.0/25 of our routes only.
	m.Self.Routes = []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}
	c := m.Peers[1]
	c.Reach = []netip.Prefix{netip.MustParsePrefix("10.30.0.0/25")}
	got = ChildSpecs(m, c)
	if len(got) != 2 || got[0].Name != "mesh" || got[1].Name != "routes-from" ||
		strings.Join(got[1].Local, " ") != "10.30.0.0/25" || strings.Join(got[1].Remote, " ") != "100.96.0.1/32" {
		t.Fatalf("router side: %+v", got)
	}
	if n := ChildNames(m, b); len(n) != 1 || FirstChild(m, b) != "routes-to" {
		t.Fatalf("names %v first %s", n, FirstChild(m, b))
	}
	if Conn(m, b, Options{}).Sub("children").Sub("mesh") != nil {
		t.Fatal("NoDevice peer must not get a mesh child")
	}
}
