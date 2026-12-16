// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !windows && !linux

// pqmesh-tray is the Windows notification-area app. On Linux and macOS use
// pqmeshd status / connect / disconnect / login (desktop apps are planned).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "pqmesh-tray is the Windows tray app; here use: pqmeshd status | connect | disconnect | login")
	os.Exit(2)
}
