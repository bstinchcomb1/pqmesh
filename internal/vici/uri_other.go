// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !windows && !darwin

package vici

// DefaultURI is charon's VICI socket as pqmesh's strongswan.conf sets it.
const DefaultURI = "unix:///run/pqmesh/charon.vici"
