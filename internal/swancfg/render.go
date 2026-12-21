// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package swancfg turns a NetMap into strongSwan configuration: VICI
// load-conn messages for the agent, and an equivalent swanctl.conf for humans
// and auditors. All algorithm choices come from package cnsa2.
package swancfg

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

// ConnPrefix marks connections owned by pqmesh; anything else in charon is
// left alone (useful when an operator runs other tunnels on the same host).
const ConnPrefix = "pqmesh-"

// Options tweak rendering.
type Options struct {
	// StartAction for mesh children: "trap" (on-demand, default) or "start".
	StartAction string
	// ReauthTime replaces IKE SA rekeying (see docs/COMPLIANCE.md: a
	// reauthentication re-runs IKE_SA_INIT + IKE_INTERMEDIATE, so every IKE SA
	// is keyed exactly as the CNSA 2.0 IPsec profile requires).
	ReauthTime string
	// ChildRekeyTime for ESP SAs (CREATE_CHILD_SA with ML-KEM-1024 PFS).
	ChildRekeyTime string
	// IfID, when non-zero, binds SAs/policies to an XFRM interface (route-based).
	IfID uint32
	// KeepUp selects peers (node name, tag:<t>, or *) whose tunnels this node
	// dials out to and keeps established instead of waiting for traffic: it
	// redials at once after a dead-peer timeout or a close, and keeps retrying
	// through an outage. Nodes behind carrier-grade NAT (cellular backhaul)
	// need this, because nobody can dial in to them. The tunnel to the control
	// node is always kept up from every other node.
	KeepUp []string
	// DPDDelay is how long a tunnel may stay silent before charon probes the
	// peer (dead-peer detection). Each idle probe is a ~90-byte exchange; on a
	// metered link a longer delay trades detection time for data. Default 30s.
	DPDDelay string
	// NoTrap is for IPsec backends that cannot combine trap policies with
	// installed SAs: strongSwan's kernel-wfp (Windows) installs a trap as a
	// WFP block filter that stays in place, and a block in any sublayer beats
	// the SA's tunnel filter, so every packet is dropped. Without traps, every
	// peer with a known endpoint is kept up (the agent dials each child), and
	// peers nobody can dial wait for the peer to dial in. No drop shunts
	// either (kernel-wfp has none): traffic with no SA ends at the overlay
	// route, which leads nowhere, so the overlay still fails closed.
	NoTrap bool
	// Mediation: this node's charon has the IKEv2 Mediation Extension
	// (pqmesh's patches 0006-0009), and peers that are both behind NAT connect
	// through the control node's mediation server (see Mediated).
	Mediation bool
}

func (o *Options) defaults() {
	if o.StartAction == "" {
		o.StartAction = "trap"
	}
	if o.ReauthTime == "" {
		o.ReauthTime = "4h"
	}
	if o.ChildRekeyTime == "" {
		o.ChildRekeyTime = "1h"
	}
	if o.DPDDelay == "" {
		o.DPDDelay = "30s"
	}
}

// ConnName returns the connection name for a peer.
func ConnName(peer string) string { return ConnPrefix + peer }

func hostPrefix(a netip.Addr) string {
	return netip.PrefixFrom(a, a.BitLen()).String()
}

// DefaultNATTPort is used when a node does not announce its own IKE port.
const DefaultNATTPort = 4500

func natt(n netmap.Node) int {
	if n.IKEPort != 0 {
		return n.IKEPort
	}
	return DefaultNATTPort
}

func remoteAddrs(n netmap.Node) (addrs []string, port int) {
	port = natt(n)
	for _, e := range n.Endpoints {
		if ap, err := netip.ParseAddrPort(e); err == nil {
			addrs = append(addrs, ap.Addr().String())
			port = int(ap.Port())
			continue
		}
		addrs = append(addrs, e)
	}
	// Known endpoints come first: charon dials the first one. %any last lets
	// the peer connect from any source address as well, which is what a node
	// behind carrier-grade NAT (5G/LTE) or after a failover looks like; charon
	// otherwise refuses IKE_SA_INIT from addresses not listed here. Identity is
	// still proven by the ML-DSA-87 certificate under the pinned CA.
	addrs = append(addrs, "%any")
	return addrs, port
}

// KeptUp reports whether this node dials out to peer and keeps the tunnel
// established (see Options.KeepUp). A peer with no known endpoint cannot be
// dialled and is never kept up.
func KeptUp(m *netmap.NetMap, peer netmap.Node, o Options) bool {
	if len(peer.Endpoints) == 0 && !Mediated(m, peer, o) {
		return false // nobody can dial it: wait for it to dial in
	}
	if o.NoTrap {
		return true
	}
	if m.ControlOverlayIP.IsValid() && peer.OverlayIP == m.ControlOverlayIP && m.Self.OverlayIP != m.ControlOverlayIP {
		return true
	}
	for _, sel := range o.KeepUp {
		switch {
		case sel == "*" || sel == peer.Name:
			return true
		case strings.HasPrefix(sel, "tag:"):
			for _, t := range peer.Tags {
				if t == sel {
					return true
				}
			}
		}
	}
	return false
}

// Conn builds the VICI load-conn body for one peer.
func Conn(m *netmap.NetMap, peer netmap.Node, o Options) *vici.Message {
	o.defaults()
	raddrs, rport := remoteAddrs(peer)
	keep := KeptUp(m, peer, o)

	local := vici.NewMessage().
		Set("auth", "pubkey").
		Set("certs", []string{m.Self.CertPEM}).
		Set("id", m.Self.Subject)
	remote := vici.NewMessage().
		Set("auth", cnsa2.AuthConstraint).
		Set("id", peer.Subject).
		Set("cacerts", caCerts(m))

	child := vici.NewMessage().
		Set("mode", "tunnel").
		Set("esp_proposals", cnsa2.ESPProposals).
		Set("rekey_time", o.ChildRekeyTime).
		// Rekey long before the 32-bit ESP sequence number can wrap: at
		// 10 Gbit/s of 1400-byte packets that is ~80 minutes (no ESN; libipsec
		// does not support it).
		Set("rekey_packets", "2147483648")
	if o.NoTrap {
		// Windows' kernel IPsec (WFP) refuses a second SA for the same
		// tunnel while the first exists (FWP_E_INVALID_PARAMETER on
		// IPsecSaContextSetSpi), so a CHILD_SA rekey, which always overlaps,
		// leaves a half-installed SA and dead traffic. Windows instead
		// re-authenticates (IKE and ESP keys anew, old SAs removed first:
		// make_before_break = no in its strongswan.conf) well before a peer's
		// own CHILD rekey (54-60 min) could start.
		child.Set("rekey_time", "0").Set("rekey_packets", "0").Set("life_time", "2h")
	}
	if keep {
		// Always-on: trap policies (nothing leaks while the tunnel is down),
		// and charon redials at once after a dead-peer timeout or a close.
		// The agent makes the first dial (agent.EnsureUp): a start_action of
		// "start" would make charon tear the SA down whenever the connection
		// is reloaded with a change (a renewed certificate, a peer's new
		// endpoint) and dial again.
		start := "trap"
		if o.NoTrap {
			start = "none" // the agent dials every child
		}
		child.Set("start_action", start).
			Set("dpd_action", "restart").
			Set("close_action", "start")
	} else if o.NoTrap {
		// nobody can dial this peer: wait for it to dial in
		child.Set("start_action", "none").
			Set("dpd_action", "clear").
			Set("close_action", "none")
	} else {
		child.Set("start_action", o.StartAction).
			Set("dpd_action", "trap").
			Set("close_action", "trap")
	}
	if o.IfID != 0 {
		id := strconv.FormatUint(uint64(o.IfID), 10)
		child.Set("if_id_in", id).Set("if_id_out", id)
	}
	children := vici.NewMessage()
	for _, c := range ChildSpecs(m, peer) {
		children.Set(c.Name, child.Clone().Set("local_ts", c.Local).Set("remote_ts", c.Remote))
	}
	if !peer.NoDevice && peer.Ports != nil {
		// A drop policy for the rest of the pair keeps anything but the
		// allowed services from leaving in the clear in kernel mode; the
		// port-specific policies are more specific and win.
		if !o.NoTrap {
			children.Set("deny", vici.NewMessage().
				Set("mode", "drop").
				Set("esp_proposals", cnsa2.ESPProposals).
				Set("local_ts", []string{hostPrefix(m.Self.OverlayIP)}).
				Set("remote_ts", []string{hostPrefix(peer.OverlayIP)}).
				Set("start_action", "trap"))
		}
	}

	// pqmesh always speaks IKE "NAT-T style" (RFC 7296 2.23: non-ESP marker,
	// from the first message) between the nodes' NAT-T ports. Both ends of
	// every connection therefore agree on the ports, which keeps custom ports
	// (an Opengear appliance whose own IPsec owns 500/4500) working in both
	// directions, and means only one UDP port has to be open per node.
	c := vici.NewMessage().
		Set("version", "2").
		Set("local_addrs", []string{"%any"}).
		Set("local_port", strconv.Itoa(natt(m.Self))).
		Set("remote_addrs", raddrs).
		Set("remote_port", strconv.Itoa(rport))
	// The side that keeps a tunnel up re-authenticates first (other side 30
	// min later; each fires up to over_time early). The re-authenticating side
	// becomes the new IKE_SA's initiator, and only the initiator can move the
	// SA with MOBIKE: an appliance behind carrier NAT must stay the initiator
	// to follow its own address changes and NAT re-mappings.
	reauth := o.ReauthTime
	if d, err := time.ParseDuration(o.ReauthTime); err == nil && !keep {
		reauth = strconv.Itoa(int((d+30*time.Minute)/time.Second)) + "s"
	}
	if o.NoTrap {
		reauth = "45m" // fires 35-45 min in (over_time 10m): see the child above
	}
	c.Set("proposals", cnsa2.IKEProposals).
		Set("fragmentation", "yes").
		Set("mobike", "yes").
		Set("unique", "replace").
		Set("rekey_time", "0").
		Set("reauth_time", reauth).
		Set("over_time", "10m").
		Set("dpd_delay", o.DPDDelay).
		Set("send_certreq", "yes").
		Set("send_cert", "always")
	if keep {
		c.Set("keyingtries", "0") // retry until the link comes back
	}
	if Mediated(m, peer, o) {
		// dial through the control node's mediation server (hole punching);
		// the peer registered there under its certificate's subject
		ctl, _ := control(m)
		c.Set("mediated_by", MediationConnName(ctl.Name)).
			Set("mediation_peer", peer.Subject)
	}
	c.Set("local-1", local).
		Set("remote-1", remote).
		Set("children", children)
	return c
}

// FirstChild names the CHILD_SA to initiate to bring a peer's tunnel up.
// ChildSpecs lists the CHILD_SAs of the connection to peer, each with its
// own traffic selectors so that no pair of selectors grants more than the
// rules do (a CHILD_SA allows every local x remote combination):
//
//   - "mesh", or one child per service when the rules name ports: this
//     node's overlay address <-> the peer's (unless NoDevice);
//   - "routes-to": this node's overlay address -> the peer's routes that it
//     may reach (the peer is a subnet router);
//   - "routes-from": this node's own routes that the peer may reach -> the
//     peer's overlay address (this node is the subnet router).
func ChildSpecs(m *netmap.NetMap, peer netmap.Node) []PortChild {
	self, other := hostPrefix(m.Self.OverlayIP), hostPrefix(peer.OverlayIP)
	var out []PortChild
	if !peer.NoDevice {
		if peer.Ports == nil {
			out = append(out, PortChild{Name: "mesh", Local: []string{self}, Remote: []string{other}})
		} else {
			// Only some services: one CHILD_SA per direction and protocol
			// whose selectors carry the ports, so each IPsec stack enforces
			// them on both ends.
			out = append(out, PortChildren(m.Self.OverlayIP, peer.OverlayIP, peer.Ports)...)
		}
	}
	if len(peer.Routes) > 0 {
		out = append(out, PortChild{Name: "routes-to", Local: []string{self}, Remote: prefixStrings(peer.Routes)})
	}
	if len(peer.Reach) > 0 {
		out = append(out, PortChild{Name: "routes-from", Local: prefixStrings(peer.Reach), Remote: []string{other}})
	}
	return out
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// ChildNames lists the connection's CHILD_SAs that carry traffic (not the
// deny shunt), FirstChild first.
func ChildNames(m *netmap.NetMap, peer netmap.Node) []string {
	var names []string
	for _, c := range ChildSpecs(m, peer) {
		names = append(names, c.Name)
	}
	return names
}

// FirstChild is the child the agent initiates to bring a kept-up tunnel up.
func FirstChild(m *netmap.NetMap, peer netmap.Node) string {
	if n := ChildNames(m, peer); len(n) > 0 {
		return n[0]
	}
	return "mesh"
}

// PortChild is one service-specific CHILD_SA.
type PortChild struct {
	Name          string
	Local, Remote []string
}

// PortChildren turns port rules into CHILD_SA traffic selectors: "to-tcp"
// carries this node's connections to the peer's TCP services, "from-udp"
// the peer's connections to this node's UDP services, and so on. ICMP has no
// ports, so it gets one child ("icmp") whichever side may send it.
func PortChildren(self, peer netip.Addr, r *netmap.PortRules) []PortChild {
	ts := func(a netip.Addr, p netmap.PortSpec, ports bool) string {
		switch {
		case !ports || p.AllPorts():
			return fmt.Sprintf("%s[%d]", hostPrefix(a), p.ProtoNum())
		case p.From == p.To:
			return fmt.Sprintf("%s[%d/%d]", hostPrefix(a), p.ProtoNum(), p.From)
		default:
			return fmt.Sprintf("%s[%d/%d-%d]", hostPrefix(a), p.ProtoNum(), p.From, p.To)
		}
	}
	group := func(specs []string) map[string][]netmap.PortSpec {
		g := map[string][]netmap.PortSpec{}
		for _, s := range specs {
			if p, err := netmap.ParsePortSpec(s); err == nil {
				g[p.Proto] = append(g[p.Proto], p)
			}
		}
		return g
	}
	to, from := group(r.To), group(r.From)
	var out []PortChild
	if len(to["icmp"])+len(from["icmp"]) > 0 {
		icmp := netmap.PortSpec{Proto: "icmp", To: 65535}
		out = append(out, PortChild{Name: "icmp", Local: []string{ts(self, icmp, false)}, Remote: []string{ts(peer, icmp, false)}})
	}
	for _, proto := range []string{"tcp", "udp"} {
		if ps := to[proto]; len(ps) > 0 { // services on the peer: this node connects out
			c := PortChild{Name: "to-" + proto, Local: []string{ts(self, ps[0], false)}}
			for _, p := range ps {
				c.Remote = append(c.Remote, ts(peer, p, true))
			}
			out = append(out, c)
		}
		if ps := from[proto]; len(ps) > 0 { // services on this node: the peer connects in
			c := PortChild{Name: "from-" + proto, Remote: []string{ts(peer, ps[0], false)}}
			for _, p := range ps {
				c.Local = append(c.Local, ts(self, p, true))
			}
			out = append(out, c)
		}
	}
	return out
}

// Conns renders every peer connection keyed by connection name.
func Conns(m *netmap.NetMap, o Options) map[string]*vici.Message {
	out := mediationConns(m, o)
	for _, p := range m.SortedPeers() {
		out[ConnName(p.Name)] = Conn(m, p, o)
	}
	return out
}

// SwanctlConf renders an equivalent swanctl.conf. Certificates are
// referenced by file name (written next to it by the caller).
func SwanctlConf(m *netmap.NetMap, o Options) string {
	var b strings.Builder
	b.WriteString("# Generated by pqmesh. Do not edit: the agent overwrites this file.\n")
	b.WriteString("# Profile: CNSA 2.0 (draft-guthrie-cnsa2-ipsec-profile)\n")
	b.WriteString("connections {\n")
	conns := Conns(m, o)
	names := make([]string, 0, len(conns))
	for n := range conns {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "  %s {\n", n)
		writeSection(&b, conns[n], 2)
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func writeSection(b *strings.Builder, m *vici.Message, ind int) {
	pad := strings.Repeat("  ", ind)
	for _, k := range m.Keys() {
		v, _ := m.Get(k)
		key := k
		if strings.HasSuffix(k, "-1") { // local-1 -> local
			key = strings.TrimSuffix(k, "-1")
		}
		switch t := v.(type) {
		case string:
			fmt.Fprintf(b, "%s%s = %s\n", pad, key, quote(t))
		case []string:
			switch k {
			case "certs":
				fmt.Fprintf(b, "%s%s = node.pem\n", pad, key)
			case "cacerts":
				fmt.Fprintf(b, "%s%s = ca.pem\n", pad, key)
			default:
				fmt.Fprintf(b, "%s%s = %s\n", pad, key, strings.Join(t, ","))
			}
		case *vici.Message:
			if key == "id" || strings.Contains(key, " ") {
				continue
			}
			fmt.Fprintf(b, "%s%s {\n", pad, key)
			writeSection(b, t, ind+1)
			fmt.Fprintf(b, "%s}\n", pad)
		}
	}
}

// quote wraps values containing swanctl.conf metacharacters (DNs etc.).
func quote(v string) string {
	if strings.ContainsAny(v, " ,=#{}\"") {
		return strconv.Quote(v)
	}
	return v
}

// caCerts are the CAs a peer's certificate may chain to: the mesh CA, and
// during a rollover the new one too.
func caCerts(m *netmap.NetMap) []string {
	if m.NextCAPEM != "" {
		return []string{m.CAPEM, m.NextCAPEM}
	}
	return []string{m.CAPEM}
}
