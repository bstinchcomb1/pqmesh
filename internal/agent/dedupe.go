// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"fmt"
	"sort"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/swancfg"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

// Both sides of a pair can start a tunnel at the same moment, when traffic
// hits the trap policies on both or both keep the pair up. Each side then
// holds two IKE_SAs with the other. strongSwan's uniqueness check (unique =
// replace) usually settles that, but it misses IKE_AUTH exchanges that cross:
// neither side sees the other's IKE_SA as established yet. Both sides must
// close the same IKE_SA, or each closes a different one and the tunnel is
// gone. So the pair keeps the IKE_SA started by the node with the smaller
// name: only the node with the larger name closes anything, and only IKE_SAs
// it started itself.

// dupSettle is how long both IKE_SAs must have been up first. strongSwan's own
// uniqueness check closes a duplicate after 10 s; leave it that long and more,
// so the two never close one each.
const dupSettle = 20 * time.Second

type ikeSA struct {
	Conn        string
	ID          string
	Initiator   bool
	Established time.Duration // < 0: not established
}

// duplicates returns the IKE_SAs self should close. peerOf maps connection
// names to peer names.
func duplicates(self string, peerOf map[string]string, sas []ikeSA) []ikeSA {
	byConn := map[string][]ikeSA{}
	for _, s := range sas {
		if _, ok := peerOf[s.Conn]; ok && s.Established >= 0 {
			byConn[s.Conn] = append(byConn[s.Conn], s)
		}
	}
	var out []ikeSA
	for conn, list := range byConn {
		if self < peerOf[conn] {
			continue // the peer closes the IKE_SAs it started
		}
		var mine, theirs int
		settled := true
		for _, s := range list {
			if s.Initiator {
				mine++
			} else {
				theirs++
			}
			if s.Established < dupSettle {
				settled = false
			}
		}
		if mine == 0 || theirs == 0 || !settled {
			continue // no crossed dial, or strongSwan may still settle it
		}
		for _, s := range list {
			if s.Initiator {
				out = append(out, s)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Conn+"#"+out[i].ID < out[j].Conn+"#"+out[j].ID })
	return out
}

// DropDuplicates closes the IKE_SAs this node started to a peer that started
// one to it at the same moment (see duplicates). It returns what it closed.
func (a *Agent) DropDuplicates(m *netmap.NetMap) ([]string, error) {
	peerOf := map[string]string{}
	for _, p := range m.SortedPeers() {
		peerOf[swancfg.ConnName(p.Name)] = p.Name
	}
	if len(peerOf) == 0 {
		return nil, nil
	}
	c, err := vici.Dial(a.VICI)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	evs, err := c.Streamed("list-sas", "list-sa", vici.NewMessage().Set("noblock", "yes"))
	if err != nil {
		return nil, err
	}
	var sas []ikeSA
	for _, ev := range evs {
		for _, k := range ev.Keys() {
			s := ev.Sub(k)
			if s == nil {
				continue
			}
			est := time.Duration(-1)
			if s.Str("state") == "ESTABLISHED" {
				var secs int
				fmt.Sscan(s.Str("established"), &secs)
				est = time.Duration(secs) * time.Second
			}
			sas = append(sas, ikeSA{Conn: k, ID: s.Str("uniqueid"), Initiator: s.Str("initiator") == "yes", Established: est})
		}
	}
	var closed []string
	for _, d := range duplicates(m.Self.Name, peerOf, sas) {
		// timeout -1: return at once; the DELETE tells the peer
		if _, err := c.Command("terminate", vici.NewMessage().Set("ike-id", d.ID).Set("timeout", "-1")); err != nil {
			return closed, fmt.Errorf("close duplicate IKE_SA %s #%s: %w", d.Conn, d.ID, err)
		}
		closed = append(closed, d.Conn+" #"+d.ID)
	}
	return closed, nil
}
