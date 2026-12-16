// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !windows

package main

import (
	"context"
	"errors"
	"io"
	"os"
)

var errWindowsOnly = errors.New("Windows only: on Linux use the systemd units (pqmesh-charon.service, pqmeshd.service); on macOS the launchd daemons")

func serviceLog() io.Writer                          { return os.Stderr }
func runService(func(context.Context)) error         { return errWindowsOnly }
func installWindows(io.Writer, string, string) error { return errWindowsOnly }
func uninstallWindows(io.Writer, bool) error         { return errWindowsOnly }
