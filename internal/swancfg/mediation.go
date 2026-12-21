// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package swancfg

import (
	"net/netip"
	"strconv"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

// Hole punching: two nodes that are both behind NAT cannot dial each other,
// but both can reach the control node. With strongSwan's IKEv2 Mediation
// Extension each such node keeps a mediation IKE_SA with the control node,
// which relays their local and NAT-mapped (server-reflexive) addresses when
// one of them wants the other; both then send authenticated connectivity
// checks until a path through both NATs opens, and the tunnel runs directly
// between them. The control node relays, it never carries the traffic.
//
// pqmesh's strongSwan patches make this work with the CNSA 2.0 profile and
// with pqmesh's isolation: 0006 (the extension with ML-KEM's IKE_INTERMEDIATE
// exchange), 0007 (SHA-384 for the connectivity checks), 0008 (a mediation
// IKE_SA gets a mediation connection, so it does not replace the node's own
// tunnel with the control node) and 0009 (a node answers a relayed request
// only from a peer it has a mediated connection with, which pqmesh renders
// only for peers the rules allow: nobody else learns its addresses).

// MediationConnName names the mediation connection with peer: on a device,
// with the control node; on the control node, one per device. Node names
// cannot contain '.', so it never collides with ConnName.
func MediationConnName(peer string) string { return ConnPrefix + "mediation." + peer }

// isControl reports whether n is the control node.
func isControl(m *netmap.NetMap, n netmap.Node) bool {
	return m.ControlOverlayIP.IsValid() && n.OverlayIP == m.ControlOverlayIP
}

// control returns the control node's peer entry.
func control(m *netmap.NetMap) (netmap.Node, bool) {
	for _, p := range m.Peers {
		if isControl(m, p) {
			return p, true
		}
	}
	return netmap.Node{}, false
}

// cgnat is the shared address space of carrier-grade NAT (RFC 6598).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// public reports whether endpoint e can be dialled from anywhere: a global
// unicast address that is not private (RFC 1918, ULA) or carrier-grade NAT,
// or a DNS name (an operator configured it, so it resolves to something
// reachable).
func public(e string) bool {
	a, err := netip.ParseAddr(e)
	if ap, perr := netip.ParseAddrPort(e); perr == nil {
		a, err = ap.Addr(), nil
	}
	if err != nil {
		return true // a name
	}
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

func hasPublic(eps []string) bool {
	for _, e := range eps {
		if public(e) {
			return true
		}
	}
	return false
}

// Mediated reports whether the tunnel with peer is set up through the
// control node's mediation server: both nodes have the extension, neither has
// a public endpoint the other could dial (a pair with one public side keeps
// dialling it directly, as without mediation), and neither is the control
// node. Both ends decide alike from the same netmap data.
func Mediated(m *netmap.NetMap, peer netmap.Node, o Options) bool {
	if !o.Mediation || !m.Self.Mediation || !peer.Mediation || isControl(m, m.Self) || isControl(m, peer) {
		return false
	}
	if ctl, ok := control(m); !ok || !ctl.Mediation {
		return false
	}
	return !hasPublic(m.Self.Endpoints) && !hasPublic(peer.Endpoints)
}

// mediationConns returns the mediation connections this node needs: on a
// device behind NAT (no public endpoint), one with the control node; on the
// control node, one for every device that has the extension (who may then be
// relayed to whom is decided by the devices: patch 0009).
//
// A device stays registered whether or not it has mediated peers right now:
// when a rule change makes two devices peers, both get the new netmap at once,
// and the one that sends first must find the other already registered.
func mediationConns(m *netmap.NetMap, o Options) map[string]*vici.Message {
	out := map[string]*vici.Message{}
	if !o.Mediation || !m.Self.Mediation {
		return out
	}
	if isControl(m, m.Self) {
		for _, p := range m.SortedPeers() {
			if p.Mediation && !p.NoDevice {
				out[MediationConnName(p.Name)] = mediationConn(m, p, o, false)
			}
		}
		return out
	}
	ctl, ok := control(m)
	if !ok || !ctl.Mediation || hasPublic(m.Self.Endpoints) {
		return out // a device others can dial is never mediated
	}
	out[MediationConnName(ctl.Name)] = mediationConn(m, ctl, o, true)
	return out
}

// mediationConn is an IKE_SA with no CHILD_SA (mediation = yes): keyed and
// authenticated like every other pqmesh IKE_SA (ML-KEM-1024, ML-DSA-87).
// The device dials and keeps it up; the control node only accepts it.
func mediationConn(m *netmap.NetMap, peer netmap.Node, o Options, dial bool) *vici.Message {
	o.defaults()
	raddrs, rport := remoteAddrs(peer)
	// The device re-authenticates; the control node, which as the mediation
	// server cannot re-establish the IKE_SA, waits 30 minutes longer.
	reauth := o.ReauthTime
	if d, err := time.ParseDuration(o.ReauthTime); err == nil && !dial {
		reauth = strconv.Itoa(int((d+30*time.Minute)/time.Second)) + "s"
	}
	c := vici.NewMessage().
		Set("version", "2").
		Set("local_addrs", []string{"%any"}).
		Set("local_port", strconv.Itoa(natt(m.Self))).
		Set("remote_addrs", raddrs).
		Set("remote_port", strconv.Itoa(rport)).
		Set("proposals", cnsa2.IKEProposals).
		Set("fragmentation", "yes").
		Set("mobike", "yes").
		Set("unique", "replace").
		Set("rekey_time", "0").
		Set("reauth_time", reauth).
		Set("over_time", "10m").
		Set("dpd_delay", o.DPDDelay).
		Set("send_certreq", "yes").
		Set("send_cert", "always").
		Set("mediation", "yes")
	if dial {
		c.Set("keyingtries", "0") // retry until the link comes back
	}
	return c.Set("local-1", vici.NewMessage().
		Set("auth", "pubkey").
		Set("certs", []string{m.Self.CertPEM}).
		Set("id", m.Self.Subject)).
		Set("remote-1", vici.NewMessage().
			Set("auth", cnsa2.AuthConstraint).
			Set("id", peer.Subject).
			Set("cacerts", caCerts(m)))
}
