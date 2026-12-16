// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package iptables picks the iptables command that works on this host.
//
// A Linux host can have two: the legacy one, with its own kernel tables, and
// the nftables-backed one. Which of them is "iptables" depends on the
// distribution and on what a package pulled in (Fedora can end up with the
// legacy one). In a container the legacy tables exist only if the host kernel
// already loaded their modules, so "iptables -t raw" can fail while
// "iptables-nft -t raw" works. The default command is used whenever it works;
// another is only tried when it doesn't, so a healthy host never has the
// other backend's modules loaded as a side effect.
package iptables

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// Names are the commands tried, in order: the host's default first.
var Names = []string{"iptables", "iptables-nft", "iptables-legacy"}

var (
	mu    sync.Mutex
	cache = map[string]string{} // table -> command that works
)

// Commands returns the installed commands from Names, skipping any that is
// the same program as an earlier one (iptables is usually a link to one of
// the others).
func Commands() []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range Names {
		p, err := exec.LookPath(n)
		if err != nil {
			continue
		}
		key := p
		if r, err := filepath.EvalSymlinks(p); err == nil {
			key = r
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, n)
	}
	return out
}

// For returns the first command that can use table ("raw", "filter", "nat").
// The answer is remembered for the life of the process.
func For(table string) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if c, ok := cache[table]; ok {
		return c, nil
	}
	cmds := Commands()
	if len(cmds) == 0 {
		return "", errors.New("iptables is not installed")
	}
	var errs []string
	for _, c := range cmds {
		out, err := exec.Command(c, "-t", table, "-S").CombinedOutput()
		if err == nil {
			cache[table] = c
			return c, nil
		}
		msg, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		errs = append(errs, fmt.Sprintf("%s: %v: %s", c, err, msg))
	}
	return "", fmt.Errorf("no iptables command can use the %s table here (%s)", table, strings.Join(errs, "; "))
}

// reset forgets the remembered commands (tests).
func reset() {
	mu.Lock()
	cache = map[string]string{}
	mu.Unlock()
}
