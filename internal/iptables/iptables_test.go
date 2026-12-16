// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package iptables

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// fakeBin writes a shell script named name into dir that exits with code.
func fakeBin(t *testing.T, dir, name string, code int) {
	t.Helper()
	s := "#!/bin/sh\necho \"$0 $*\" >> \"$IPT_LOG\"\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o755); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("IPT_LOG", filepath.Join(dir, "log"))
	reset()
	t.Cleanup(reset)
	return dir
}

func TestForPrefersDefault(t *testing.T) {
	dir := setup(t)
	fakeBin(t, dir, "iptables", 0)
	fakeBin(t, dir, "iptables-nft", 0)
	fakeBin(t, dir, "iptables-legacy", 0)
	c, err := For("raw")
	if err != nil || c != "iptables" {
		t.Fatalf("For = %q, %v; want iptables", c, err)
	}
	// only the default was probed: the other backends' modules stay unloaded
	b, _ := os.ReadFile(filepath.Join(dir, "log"))
	if got := string(b); got != filepath.Join(dir, "iptables")+" -t raw -S\n" {
		t.Fatalf("probed:\n%s", got)
	}
}

func TestForFallsBack(t *testing.T) {
	// Fedora container: legacy iptables is the default, its raw table can't
	// be loaded, the nftables-backed command works.
	dir := setup(t)
	fakeBin(t, dir, "iptables", 3)
	fakeBin(t, dir, "iptables-nft", 0)
	c, err := For("raw")
	if err != nil || c != "iptables-nft" {
		t.Fatalf("For = %q, %v; want iptables-nft", c, err)
	}
	// remembered: no second probe
	os.Remove(filepath.Join(dir, "log"))
	if c, _ := For("raw"); c != "iptables-nft" {
		t.Fatalf("cached For = %q", c)
	}
	if _, err := os.Stat(filepath.Join(dir, "log")); err == nil {
		t.Fatal("For probed again")
	}
}

func TestForNothingWorks(t *testing.T) {
	dir := setup(t)
	fakeBin(t, dir, "iptables", 3)
	if _, err := For("raw"); err == nil {
		t.Fatal("For succeeded with a broken iptables")
	}
	os.Setenv("PATH", t.TempDir())
	reset()
	if _, err := For("raw"); err == nil {
		t.Fatal("For succeeded with no iptables")
	}
}

func TestCommandsSkipsLinks(t *testing.T) {
	dir := setup(t)
	fakeBin(t, dir, "iptables-nft", 0)
	fakeBin(t, dir, "iptables-legacy", 0)
	if err := os.Symlink(filepath.Join(dir, "iptables-nft"), filepath.Join(dir, "iptables")); err != nil {
		t.Fatal(err)
	}
	got := Commands()
	if len(got) != 2 || got[0] != "iptables" || got[1] != "iptables-legacy" {
		t.Fatalf("Commands = %v", got)
	}
}
