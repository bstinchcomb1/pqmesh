// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !linux

package agent

import "github.com/bstinchcomb1/pqmesh/internal/netmap"

// ensurePortRoutes: only Linux's kernel IPsec backend leaves port-specific
// policies without a route (macOS and Windows route the overlay themselves).
func ensurePortRoutes(*netmap.NetMap) error { return nil }
