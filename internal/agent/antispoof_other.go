// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !linux && !darwin

package agent

import (
	"fmt"
	"net/netip"
	"runtime"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// EnsureAntiSpoof is not implemented on this platform yet (macOS: pf rule,
// see docs/PLATFORMS.md).
func EnsureAntiSpoof(netip.Prefix) (bool, error) {
	return false, fmt.Errorf("anti-spoofing for userspace ESP is not implemented on %s yet", runtime.GOOS)
}

// EnsureRouter: subnet routing is implemented on Linux (and the Docker
// image); other platforms are clients only.
func EnsureRouter(m *netmap.NetMap) (bool, error) {
	if len(m.Self.Routes) > 0 {
		return false, fmt.Errorf("this node is set to route %v, but subnet routing is only implemented on Linux", m.Self.Routes)
	}
	return false, nil
}
