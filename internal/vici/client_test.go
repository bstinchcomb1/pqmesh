// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package vici

import (
	"errors"
	"fmt"
	"testing"
)

func TestIsUnavailable(t *testing.T) {
	_, err := Dial("unix://" + t.TempDir() + "/charon.vici")
	if err == nil || !IsUnavailable(fmt.Errorf("connect to charon: %w", err)) {
		t.Fatalf("missing socket: %v", err)
	}
	if IsUnavailable(errors.New("vici: unsupported URI")) {
		t.Fatal("other errors are not 'unavailable'")
	}
}
