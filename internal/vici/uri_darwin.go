// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package vici

// DefaultURI is charon's VICI socket on macOS (no /run there; see
// deploy/macos/strongswan.conf).
const DefaultURI = "unix:///var/run/pqmesh/charon.vici"
