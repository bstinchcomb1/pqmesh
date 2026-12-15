// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build !unix

package control

import "errors"

func lockFile(string) (func(), error) {
	return nil, errors.New("pqmesh-control is supported on Linux/BSD/macOS only")
}
