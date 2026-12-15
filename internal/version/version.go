// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package version carries build metadata, set at link time:
//
//	go build -ldflags "-X github.com/bstinchcomb1/pqmesh/internal/version.Version=v0.1.0 \
//	                   -X github.com/bstinchcomb1/pqmesh/internal/version.Commit=$(git rev-parse --short HEAD)"
package version

import (
	"fmt"
	"runtime"
)

var (
	// Version is the release tag (e.g. v0.1.0), "dev" for local builds.
	Version = "dev"
	// Commit is the short git commit hash.
	Commit = "unknown"
)

// String returns a one-line version banner for the named program.
func String(prog string) string {
	return fmt.Sprintf("%s %s (commit %s, %s, %s/%s)", prog, Version, Commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
