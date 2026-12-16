// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// Split DNS on macOS: one /etc/resolver/<domain> file per netmap domain,
// which the system resolver uses for that domain and everything under it.
// Files that pqmesh wrote and the netmap no longer names are removed.
const resolverDir = "/etc/resolver"
const resolverMark = "# written by pqmesh: do not edit\n"

func ensureDNS(m *netmap.NetMap) error {
	want := map[string]string{}
	for _, d := range m.DNS {
		var b strings.Builder
		b.WriteString(resolverMark)
		for _, s := range d.Servers {
			b.WriteString("nameserver " + s.String() + "\n")
		}
		want[d.Domain] = b.String()
	}
	if len(want) > 0 {
		if err := os.MkdirAll(resolverDir, 0o755); err != nil {
			return err
		}
	}
	ents, _ := os.ReadDir(resolverDir)
	for _, e := range ents {
		p := filepath.Join(resolverDir, e.Name())
		if _, keep := want[e.Name()]; keep {
			continue
		}
		if b, err := os.ReadFile(p); err == nil && strings.HasPrefix(string(b), resolverMark) {
			_ = os.Remove(p)
		}
	}
	for d, body := range want {
		p := filepath.Join(resolverDir, d)
		if b, err := os.ReadFile(p); err == nil && string(b) == body {
			continue
		}
		if b, err := os.ReadFile(p); err == nil && !strings.HasPrefix(string(b), resolverMark) {
			continue // someone else's file for that domain: leave it
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}
