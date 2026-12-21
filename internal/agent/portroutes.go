// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"net/netip"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// portRoutePeers lists the overlay addresses of peers that are reached only
// through port-specific CHILD_SAs (access rules with --port). strongSwan's
// kernel backend installs no route for a policy that names a protocol or a
// port, so without one of its own such a peer meets the overlay's unreachable
// route: a connection fails before the kernel looks at the IPsec policy, and
// the trap never fires. The agent routes these peers itself (Linux,
// portroutes_linux.go). Anything the rules do not allow still meets the pair's
// drop policy, so nothing leaves in the clear.
func portRoutePeers(m *netmap.NetMap) []netip.Addr {
	var out []netip.Addr
	for _, p := range m.SortedPeers() {
		if p.Ports != nil && !p.NoDevice && p.OverlayIP.IsValid() {
			out = append(out, p.OverlayIP)
		}
	}
	return out
}
