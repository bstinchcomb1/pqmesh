// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !linux

package agent

import (
	"fmt"
	"net/netip"
	"runtime"
)

// EnsureAntiSpoof is not implemented on this platform yet (macOS: pf rule,
// see docs/PLATFORMS.md).
func EnsureAntiSpoof(netip.Prefix) (bool, error) {
	return false, fmt.Errorf("anti-spoofing for userspace ESP is not implemented on %s yet", runtime.GOOS)
}
