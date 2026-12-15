// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package netmap

import (
	"strings"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	good := map[string]string{"tcp/22": "tcp/22", "TCP/22": "tcp/22", "udp/1000-2000": "udp/1000-2000",
		"tcp": "tcp", "icmp": "icmp", "tcp/0-65535": "", "udp/53-53": "udp/53"}
	for in, want := range good {
		p, err := ParsePortSpec(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q accepted (port 0)", in)
			}
			continue
		}
		if err != nil || p.String() != want {
			t.Errorf("%q -> %q %v", in, p.String(), err)
		}
	}
	for _, bad := range []string{"", "ssh", "tcp/", "tcp/70000", "tcp/22-21", "icmp/8", "esp", "tcp/22,23", "tcp/a"} {
		if _, err := ParsePortSpec(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	n, err := NormPorts([]string{"tcp/443", "icmp", "tcp/22", "TCP/22"})
	if err != nil || strings.Join(n, ",") != "icmp,tcp/22,tcp/443" {
		t.Fatalf("NormPorts %v %v", n, err)
	}
}

func FuzzParsePortSpec(f *testing.F) {
	for _, s := range []string{"tcp/22", "udp/1-65535", "icmp", "tcp", "tcp/0", "x/1", "tcp/5-4"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePortSpec(s)
		if err != nil {
			return
		}
		if p.From > p.To || (p.Proto != "icmp" && p.From == 0 && !p.AllPorts()) {
			t.Fatalf("%q parsed to a bad range %+v", s, p)
		}
		q, err := ParsePortSpec(p.String())
		if err != nil || q != p {
			t.Fatalf("%q: round trip %q -> %+v %v", s, p.String(), q, err)
		}
	})
}
