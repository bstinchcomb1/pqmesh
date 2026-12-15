// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !linux

package main

import (
	"log"
	"time"
)

func radio(_, _ string, _, _ time.Duration, _ float64, _ int, _ bool, _, _ string) {
	log.Fatal("ogsim radio needs Linux (AF_PACKET)")
}
