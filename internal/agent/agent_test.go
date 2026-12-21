// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
	"github.com/bstinchcomb1/pqmesh/internal/vici/vicitest"
)

func nm(peers ...string) *netmap.NetMap {
	m := &netmap.NetMap{Version: 1, CAPEM: "CA", OverlayCIDR: netip.MustParsePrefix("100.96.0.0/12"),
		Self: netmap.Node{Name: "self", OverlayIP: netip.MustParseAddr("100.96.0.2"), Subject: "O=t, CN=self", CertPEM: "C"}}
	for i, p := range peers {
		m.Peers = append(m.Peers, netmap.Node{Name: p, OverlayIP: netip.AddrFrom4([4]byte{100, 96, 0, byte(10 + i)}), Subject: "O=t, CN=" + p})
	}
	return m
}

func newAgent(t *testing.T) (*Agent, *vicitest.Server) {
	s := vicitest.New(t)
	key := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(key, []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Agent{VICI: s.URI, KeyPath: key}, s
}

func TestApplyAddsAndRemovesPeers(t *testing.T) {
	a, s := newAgent(t)
	if err := a.Apply(nm("a", "b")); err != nil {
		t.Fatal(err)
	}
	if got := s.ConnNames(); !reflect.DeepEqual(got, []string{"pqmesh-a", "pqmesh-b"}) {
		t.Fatalf("conns %v", got)
	}
	// An operator's own connection must survive; a removed peer's SA is torn down.
	s.Conns["site-to-site"] = vici.NewMessage()
	s.SAs["pqmesh-b"] = vici.NewMessage().Set("state", "ESTABLISHED")
	if err := a.Apply(nm("a")); err != nil {
		t.Fatal(err)
	}
	if got := s.ConnNames(); !reflect.DeepEqual(got, []string{"pqmesh-a", "site-to-site"}) {
		t.Fatalf("conns after removal %v", got)
	}
	if _, ok := s.SAs["pqmesh-b"]; ok {
		t.Fatal("SA of removed peer was not terminated")
	}
}

func TestMissingAndLibipsec(t *testing.T) {
	a, s := newAgent(t)
	m := nm("a", "b")
	if err := a.Apply(m); err != nil {
		t.Fatal(err)
	}
	delete(s.Conns, "pqmesh-b") // e.g. `swanctl --load-conns` wiped it
	miss, err := a.Missing(m)
	if err != nil || !reflect.DeepEqual(miss, []string{"pqmesh-b"}) {
		t.Fatalf("missing %v %v", miss, err)
	}
	if lib, err := a.UsesLibipsec(); err != nil || !lib {
		t.Fatalf("libipsec %v %v", lib, err)
	}
}

func TestStatus(t *testing.T) {
	a, s := newAgent(t)
	m := nm("a", "b")
	s.SAs["pqmesh-a"] = vici.NewMessage().Set("state", "ESTABLISHED").Set("remote-host", "198.51.100.1").
		Set("remote-port", "4500").Set("encr-alg", "AES_GCM_16").Set("encr-keysize", "256").
		Set("prf-alg", "PRF_HMAC_SHA2_384").Set("dh-group", "ECP_384").Set("ake1", "ML_KEM_1024").Set("established", "42")
	st, err := a.Status(m)
	if err != nil {
		t.Fatal(err)
	}
	if st[0].State != "established" || st[0].Algorithms == "" || st[0].Established.Seconds() != 42 {
		t.Fatalf("status a: %+v", st[0])
	}
	if st[1].State != "idle (on demand)" {
		t.Fatalf("status b: %+v", st[1])
	}
}

func TestLocalEndpointsExcludesOverlay(t *testing.T) {
	for _, e := range LocalEndpoints(netip.MustParsePrefix("0.0.0.0/0")) {
		if netip.MustParseAddr(e).Is4() {
			t.Fatalf("IPv4 %s not excluded by overlay 0.0.0.0/0", e)
		}
	}
}

// Fetch: 304 means "no change"; a compact netmap is completed from the PEMs
// the agent already pins; a compact netmap naming a different CA is refused.
func TestFetchLongPollCompact(t *testing.T) {
	m := nm("peer")
	m.ControlOverlayIP = netip.MustParseAddr("127.0.0.1")
	var serve func(w http.ResponseWriter, r *http.Request)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serve(w, r) }))
	defer ts.Close()
	port := ts.Listener.Addr().(*net.TCPAddr).Port

	serve = func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("known") != "1" || q.Get("wait") != "2" || q.Get("ca") != netmap.PEMHash("CA") || q.Get("cert") != netmap.PEMHash("C") {
			t.Errorf("unexpected query %s", r.URL.RawQuery)
		}
		w.WriteHeader(http.StatusNotModified)
	}
	if got, err := Fetch(context.Background(), m, port, 2*time.Second); got != nil || err != nil {
		t.Fatalf("304: got %v, %v", got, err)
	}

	next := *nm("peer", "new")
	next.Version, next.CAPEM, next.Self.CertPEM, next.CASHA384 = 2, "", "", netmap.PEMHash("CA")
	serve = func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(next) }
	got, err := Fetch(context.Background(), m, port, time.Second)
	if err != nil || got.Version != 2 || got.CAPEM != "CA" || got.Self.CertPEM != "C" || len(got.Peers) != 2 {
		t.Fatalf("compact netmap: %+v, %v", got, err)
	}

	// the CRL: sent in full when new, left out (by hash) when the agent has it
	next.CRLPEM = "CRL1"
	got, err = Fetch(context.Background(), m, port, time.Second)
	if err != nil || got.CRLPEM != "CRL1" || got.CRLSHA384 != "" {
		t.Fatalf("new CRL: %+v %v", got, err)
	}
	m.CRLPEM = "CRL1"
	next.CRLPEM, next.CRLSHA384 = "", netmap.PEMHash("CRL1")
	serve = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("crl") != netmap.PEMHash("CRL1") {
			t.Errorf("agent did not name its CRL: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(next)
	}
	if got, err = Fetch(context.Background(), m, port, time.Second); err != nil || got.CRLPEM != "CRL1" {
		t.Fatalf("compact CRL: %+v %v", got, err)
	}
	next.CRLSHA384 = netmap.PEMHash("CRL2")
	if _, err := Fetch(context.Background(), m, port, time.Second); err == nil {
		t.Fatal("accepted a compact netmap naming a CRL the agent does not hold")
	}
	next.CRLSHA384 = ""

	next.CASHA384 = netmap.PEMHash("OTHER CA")
	if _, err := Fetch(context.Background(), m, port, time.Second); err == nil || !strings.Contains(err.Error(), "different CA") {
		t.Fatalf("CA change accepted: %v", err)
	}
}

// EnsureUp dials kept-up peers that have no IKE_SA, and only those.
func TestEnsureUpDialsKeptUpPeers(t *testing.T) {
	a, s := newAgent(t)
	m := nm("control", "srv", "laptop")
	m.ControlOverlayIP = m.Peers[0].OverlayIP
	for i := range m.Peers {
		m.Peers[i].Endpoints = []string{"192.0.2.1"}
	}
	m.Peers[1].Tags = []string{"tag:server"}
	a.Opts.KeepUp = []string{"tag:server"}
	got, err := a.EnsureUp(m)
	if err != nil || !reflect.DeepEqual(got, []string{"pqmesh-control", "pqmesh-srv"}) {
		t.Fatalf("first pass dialled %v, %v", got, err)
	}
	if got, err := a.EnsureUp(m); err != nil || len(got) != 0 {
		t.Fatalf("second pass must not redial tunnels in progress: %v %v", got, err)
	}
	// The peer refused: the SA is gone. Redial, but back off.
	delete(s.SAs, "pqmesh-srv")
	if got, _ := a.EnsureUp(m); len(got) != 0 {
		t.Fatalf("redialled inside the backoff window: %v", got)
	}
	a.dials["pqmesh-srv"].next = time.Now().Add(-time.Second)
	if got, _ := a.EnsureUp(m); !reflect.DeepEqual(got, []string{"pqmesh-srv"}) || a.dials["pqmesh-srv"].delay != 2*dialBackoffMin {
		t.Fatalf("after the window: %v, delay %s", got, a.dials["pqmesh-srv"].delay)
	}
	// Established: the backoff resets.
	s.SAs["pqmesh-srv"] = vici.NewMessage().Set("state", "ESTABLISHED")
	_, _ = a.EnsureUp(m)
	if a.dials["pqmesh-srv"] != nil {
		t.Fatal("backoff not reset once established")
	}
}

// An access change closes the CHILD_SAs it affects, so a narrowed rule takes
// effect at once instead of at the next re-authentication; untouched peers
// keep their SAs. The record survives an agent restart.
func TestAccessChangeClosesStaleChildren(t *testing.T) {
	a, s := newAgent(t)
	m := nm("a", "b")
	if err := a.Apply(m); err != nil {
		t.Fatal(err)
	}
	child := func(name, id string) *vici.Message {
		return vici.NewMessage().Set("name", name).Set("uniqueid", id)
	}
	s.SAs["pqmesh-a"] = vici.NewMessage().Set("state", "ESTABLISHED").
		Set("child-sas", vici.NewMessage().Set("mesh-1", child("mesh", "1")))
	s.SAs["pqmesh-b"] = vici.NewMessage().Set("state", "ESTABLISHED").
		Set("child-sas", vici.NewMessage().Set("mesh-2", child("mesh", "2")))
	// a is narrowed to tcp/22: its "mesh" child is stale
	m.Peers[0].Ports = &netmap.PortRules{To: []string{"tcp/22"}}
	m.Version++
	if err := a.Apply(m); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.Terminated, []string{"1"}) {
		t.Fatalf("terminated %v, want only a's child 1", s.Terminated)
	}
	// a restarted agent with a different rule set for a: closes its to-tcp child
	s.SAs["pqmesh-a"] = vici.NewMessage().Set("state", "ESTABLISHED").
		Set("child-sas", vici.NewMessage().Set("to-tcp-3", child("to-tcp", "3")))
	b := &Agent{VICI: s.URI, KeyPath: a.KeyPath}
	m.Peers[0].Ports = &netmap.PortRules{To: []string{"tcp/22", "tcp/443"}}
	if err := b.Apply(m); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.Terminated, []string{"1", "3"}) {
		t.Fatalf("after restart: terminated %v", s.Terminated)
	}
	// re-applying the same netmap closes nothing
	if err := b.Apply(m); err != nil || len(s.Terminated) != 2 {
		t.Fatalf("idempotent apply: %v %v", s.Terminated, err)
	}
}

// CA rollover from the agent's side: the new CA arrives (and is trusted
// alongside the pinned one), and later the pinned CA may switch to it, and
// only to it.
func TestFetchCARollover(t *testing.T) {
	m := nm("peer")
	m.ControlOverlayIP = netip.MustParseAddr("127.0.0.1")
	var next netmap.NetMap
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(next) }))
	defer ts.Close()
	port := ts.Listener.Addr().(*net.TCPAddr).Port

	next = *nm("peer")
	next.Version, next.NextCAPEM, next.ControlOverlayIP = 2, "NEWCA", m.ControlOverlayIP
	got, err := Fetch(context.Background(), m, port, time.Second)
	if err != nil || got.NextCAPEM != "NEWCA" || got.CAPEM != "CA" {
		t.Fatalf("announce: %+v %v", got, err)
	}
	m = got
	// compact: the agent holds the new CA already
	next.NextCAPEM, next.NextCASHA384, next.Version = "", netmap.PEMHash("NEWCA"), 3
	if got, err = Fetch(context.Background(), m, port, time.Second); err != nil || got.NextCAPEM != "NEWCA" {
		t.Fatalf("compact next CA: %+v %v", got, err)
	}
	// finish: switching the pin to anything but the announced CA is refused
	next.NextCASHA384, next.CAPEM, next.Version = "", "EVILCA", 4
	if _, err := Fetch(context.Background(), m, port, time.Second); err == nil {
		t.Fatal("switched to an unannounced CA")
	}
	next.CAPEM = "NEWCA"
	if got, err = Fetch(context.Background(), m, port, time.Second); err != nil || got.CAPEM != "NEWCA" || got.NextCAPEM != "" {
		t.Fatalf("finish: %+v %v", got, err)
	}
	// without an announcement, a CA change is refused as before
	plain := nm("peer")
	plain.ControlOverlayIP = m.ControlOverlayIP
	if _, err := Fetch(context.Background(), plain, port, time.Second); err == nil {
		t.Fatal("CA change without announcement accepted")
	}
}

// Without traps (Windows), the agent dials every child of every dialable
// peer, and brings up a child that is missing from an established IKE SA.
func TestEnsureUpNoTrap(t *testing.T) {
	a, s := newAgent(t)
	a.Opts.NoTrap = true
	m := nm("control", "web")
	m.ControlOverlayIP = m.Peers[0].OverlayIP
	for i := range m.Peers {
		m.Peers[i].Endpoints = []string{"192.0.2.1"}
	}
	m.Peers[1].Ports = &netmap.PortRules{To: []string{"tcp/443", "icmp"}}
	if _, err := a.EnsureUp(m); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Initiated, " "); got != "pqmesh-control/mesh pqmesh-web/icmp" {
		t.Fatalf("first pass initiated %q", got)
	}
	// web is up with only its first child: the second one gets dialled.
	s.SAs["pqmesh-web"] = vici.NewMessage().Set("state", "ESTABLISHED").
		Set("child-sas", vici.NewMessage().Set("icmp-1", vici.NewMessage().Set("name", "icmp")))
	s.Initiated = nil
	if _, err := a.EnsureUp(m); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Initiated, " "); got != "pqmesh-web/to-tcp" {
		t.Fatalf("second pass initiated %q", got)
	}
	// still missing, but inside the backoff window: no redial
	s.Initiated = nil
	_, _ = a.EnsureUp(m)
	if len(s.Initiated) != 0 {
		t.Fatalf("redialled inside the backoff window: %v", s.Initiated)
	}
}

// The netmap's control_port wins over the --control-port fallback.
func TestControlURLPort(t *testing.T) {
	m := nm("a", "control")
	m.ControlOverlayIP = m.Peers[0].OverlayIP
	if u := controlURL(m, 8080, "/healthz"); !strings.HasSuffix(u, ":8080/healthz") {
		t.Fatalf("fallback: %s", u)
	}
	m.ControlPort = 7443
	if u := controlURL(m, 8080, "/healthz"); !strings.HasSuffix(u, ":7443/healthz") {
		t.Fatalf("netmap port: %s", u)
	}
}

// The Windows adapter setup: overlay prefix length, permanent ARP entries for
// the gateway (control) and every peer, the overlay range and the subnet
// routes via the gateway, NRPT rules for split DNS.
func TestWindowsOverlayScript(t *testing.T) {
	m := nm("a", "control", "site")
	m.Self = m.Peers[0]
	m.Peers = m.Peers[1:]
	m.ControlOverlayIP = m.Peers[0].OverlayIP
	m.OverlayCIDR = netip.MustParsePrefix("100.96.0.0/12")
	m.Peers[1].Routes = []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}
	m.DNS = []netmap.DNSRoute{{Domain: "corp.example.com", Servers: []netip.Addr{netip.MustParseAddr("10.42.0.53")}}}
	s, err := overlayScript(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"$plen = 12", "$gw = '" + m.ControlOverlayIP.String() + "'",
		"$peers = @('" + m.ControlOverlayIP.String() + "','" + m.Peers[0].OverlayIP.String() + "','" + m.Peers[1].OverlayIP.String() + "')",
		"$nets = @('100.96.0.0/12','10.42.0.0/24')",
		"@{ns=@('.corp.example.com','corp.example.com'); servers=@('10.42.0.53')}",
		"-State Permanent", "-NextHop $gw -RouteMetric 1", "-Comment 'pqmesh'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// tunnel traffic is received with weak host receive, after the routes and
	// DNS; IP forwarding is never switched on
	wh := strings.Index(s, "-WeakHostReceive Enabled -PolicyStore ActiveStore")
	if wh < 0 || wh < strings.Index(s, "Clear-DnsClientCache") {
		t.Error("weak host receive is missing, or comes before the routes and DNS")
	}
	if strings.Contains(s, "-Forwarding") {
		t.Error("the script changes IP forwarding")
	}
	m.DNS[0].Domain = "x'; Remove-Item C:\\ #"
	if _, err := overlayScript(m); err == nil {
		t.Fatal("a domain that is not a DNS name reached the script")
	}
}

// On Windows a device leaves a routed network it is directly on to its LAN.
func TestWithoutLocal(t *testing.T) {
	m := nm("a", "site")
	m.Peers[1].Routes = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.42.0.0/24")}
	c := withoutLocal(m, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	if len(c.Peers[1].Routes) != 1 || c.Peers[1].Routes[0].String() != "10.42.0.0/24" || len(m.Peers[1].Routes) != 2 {
		t.Fatalf("filtered %v, original %v", c.Peers[1].Routes, m.Peers[1].Routes)
	}
}

func TestPortRoutePeers(t *testing.T) {
	m := &netmap.NetMap{Peers: []netmap.Node{
		{Name: "web", OverlayIP: netip.MustParseAddr("100.96.0.3"), Ports: &netmap.PortRules{}},
		{Name: "all", OverlayIP: netip.MustParseAddr("100.96.0.4")},
		{Name: "lan-only", OverlayIP: netip.MustParseAddr("100.96.0.5"), Ports: &netmap.PortRules{}, NoDevice: true},
	}}
	got := portRoutePeers(m)
	if len(got) != 1 || got[0] != netip.MustParseAddr("100.96.0.3") {
		t.Fatalf("portRoutePeers = %v, want only the peer reached through port-specific children", got)
	}
}
