// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package netmap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// PortRules limits what may flow between a node and one peer. In a peer
// entry: To lists the services this node may open on the peer, From the
// services the peer may open on this node. Replies always flow back. A peer
// entry without PortRules allows everything.
type PortRules struct {
	To   []string `json:"to,omitempty"`
	From []string `json:"from,omitempty"`
}

// PortSpec is one service: a protocol and a port range ("tcp/22",
// "tcp/8000-8100", "udp/161", "tcp" for every TCP port, "icmp").
type PortSpec struct {
	Proto    string // tcp | udp | icmp
	From, To uint16 // 0-65535 when the whole protocol
}

// IP protocol numbers (numeric in traffic selectors, so charon needs no
// /etc/protocols).
var protoNum = map[string]int{"icmp": 1, "tcp": 6, "udp": 17}

// ProtoNum returns the IP protocol number of p.Proto.
func (p PortSpec) ProtoNum() int { return protoNum[p.Proto] }

// AllPorts reports whether the spec covers every port of its protocol.
func (p PortSpec) AllPorts() bool { return p.From == 0 && p.To == 65535 }

func (p PortSpec) String() string {
	switch {
	case p.AllPorts():
		return p.Proto
	case p.From == p.To:
		return fmt.Sprintf("%s/%d", p.Proto, p.From)
	default:
		return fmt.Sprintf("%s/%d-%d", p.Proto, p.From, p.To)
	}
}

// ParsePortSpec parses "tcp/22", "udp/1000-2000", "tcp", "icmp".
func ParsePortSpec(s string) (PortSpec, error) {
	proto, ports, hasPorts := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "/")
	if _, ok := protoNum[proto]; !ok {
		return PortSpec{}, fmt.Errorf("port rule %q: protocol must be tcp, udp or icmp", s)
	}
	p := PortSpec{Proto: proto, From: 0, To: 65535}
	if !hasPorts {
		return p, nil
	}
	if proto == "icmp" {
		return PortSpec{}, fmt.Errorf("port rule %q: icmp takes no port", s)
	}
	lo, hi, isRange := strings.Cut(ports, "-")
	a, err := strconv.ParseUint(lo, 10, 16)
	if err != nil || a == 0 {
		return PortSpec{}, fmt.Errorf("port rule %q: bad port %q (1-65535)", s, lo)
	}
	b := a
	if isRange {
		if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
			return PortSpec{}, fmt.Errorf("port rule %q: bad port range", s)
		}
	}
	p.From, p.To = uint16(a), uint16(b)
	return p, nil
}

// NormPorts parses, de-duplicates and sorts port specs.
func NormPorts(specs []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, s := range specs {
		p, err := ParsePortSpec(s)
		if err != nil {
			return nil, err
		}
		if k := p.String(); !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (r *PortRules) validate() error {
	if len(r.To)+len(r.From) == 0 {
		return fmt.Errorf("empty port rules (leave them out to allow everything)")
	}
	for _, s := range append(append([]string{}, r.To...), r.From...) {
		if _, err := ParsePortSpec(s); err != nil {
			return err
		}
	}
	return nil
}
