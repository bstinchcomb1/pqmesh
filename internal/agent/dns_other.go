// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !linux && !darwin && !windows

package agent

import "github.com/bstinchcomb1/pqmesh/internal/netmap"

// Split DNS is not implemented on this platform (Windows: NRPT rules in the
// overlay script).
func ensureDNS(*netmap.NetMap) error { return nil }
