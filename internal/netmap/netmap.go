// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package netmap defines the network map the control server hands to each
// node: who the node is, which peers it may talk to, and how to reach them.
// It carries no secrets: private keys never leave the node that generated them.
package netmap

import (
	"bytes"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"time"
)

// Node is one member of the mesh.
type Node struct {
	// Name is a short DNS-safe label, also the certificate CN.
	Name string `json:"name"`
	// OverlayIP is the node's stable address inside the mesh (e.g. 100.96.0.7).
	OverlayIP netip.Addr `json:"overlay_ip"`
	// Routes are extra prefixes this node advertises (subnet router), optional.
	Routes []netip.Prefix `json:"routes,omitempty"`
	// Endpoints are reachable underlay addresses (IP or IP:port).
	Endpoints []string `json:"endpoints,omitempty"`
	// IKEPort is the UDP port charon listens on (500 unless the host already
	// uses it, e.g. an Opengear appliance with its own IPsec enabled).
	IKEPort int `json:"ike_port,omitempty"`
	// Subject is the node certificate's subject DN; used as the IKE identity.
	Subject string `json:"subject"`
	// CertPEM is only populated in the Self entry.
	CertPEM string `json:"cert_pem,omitempty"`
	// Tags drive ACLs (e.g. "tag:opengear", "tag:server").
	Tags []string `json:"tags,omitempty"`
	// Ports, in a peer entry, restricts traffic with that peer to these
	// services; nil allows everything.
	Ports *PortRules `json:"ports,omitempty"`
}

// NetMap is what a node receives from the control server.
type NetMap struct {
	Version int    `json:"version"`
	Self    Node   `json:"self"`
	Peers   []Node `json:"peers"`
	CAPEM   string `json:"ca_pem"`
	// CASHA384 is the hex SHA-384 of CAPEM. The control server omits CAPEM
	// (and Self.CertPEM) when the agent proves it already holds the same
	// bytes, which keeps netmap updates to about a kilobyte on metered links
	// (an ML-DSA-87 certificate is ~10 KB of PEM).
	CASHA384 string `json:"ca_sha384,omitempty"`
	// CRLPEM is the CA's current certificate revocation list (ML-DSA-87
	// signed). Omitted, like CAPEM, when the agent already holds it
	// (CRLSHA384 names it).
	CRLPEM    string `json:"crl_pem,omitempty"`
	CRLSHA384 string `json:"crl_sha384,omitempty"`
	// NextCAPEM, during a CA rollover, is the new root CA: trusted alongside
	// CAPEM, and the only CA the agent will switch its pin to. NextCRLPEM is
	// the CRL it signs. Both omitted, like CAPEM, when the agent holds them.
	NextCAPEM     string `json:"next_ca_pem,omitempty"`
	NextCASHA384  string `json:"next_ca_sha384,omitempty"`
	NextCRLPEM    string `json:"next_crl_pem,omitempty"`
	NextCRLSHA384 string `json:"next_crl_sha384,omitempty"`
	// ControlOverlayIP is where the control API listens (inside the mesh).
	ControlOverlayIP netip.Addr `json:"control_overlay_ip"`
	// ControlPort is the control API's TCP port (0: the agent's
	// --control-port, default 8080).
	ControlPort int `json:"control_port,omitempty"`
	// OverlayCIDR is the whole overlay range (anti-spoofing scope).
	OverlayCIDR netip.Prefix `json:"overlay_cidr"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Validate checks internal consistency.
func (m *NetMap) Validate() error {
	seenIP := map[netip.Addr]string{}
	seenName := map[string]bool{}
	all := append([]Node{m.Self}, m.Peers...)
	for _, n := range all {
		if !nameRE.MatchString(n.Name) {
			return fmt.Errorf("netmap: invalid node name %q", n.Name)
		}
		if seenName[n.Name] {
			return fmt.Errorf("netmap: duplicate node name %q", n.Name)
		}
		seenName[n.Name] = true
		if !n.OverlayIP.IsValid() {
			return fmt.Errorf("netmap: node %q has no overlay IP", n.Name)
		}
		if o, dup := seenIP[n.OverlayIP]; dup {
			return fmt.Errorf("netmap: overlay IP %s used by %q and %q", n.OverlayIP, o, n.Name)
		}
		seenIP[n.OverlayIP] = n.Name
		if n.Subject == "" {
			return fmt.Errorf("netmap: node %q has no certificate subject", n.Name)
		}
		if n.Ports != nil {
			if err := n.Ports.validate(); err != nil {
				return fmt.Errorf("netmap: peer %q: %w", n.Name, err)
			}
		}
	}
	if m.CAPEM == "" {
		return fmt.Errorf("netmap: missing CA certificate")
	}
	if m.ControlPort < 0 || m.ControlPort > 65535 {
		return fmt.Errorf("netmap: control_port %d out of range", m.ControlPort)
	}
	if m.OverlayCIDR.IsValid() {
		for _, n := range all {
			if !m.OverlayCIDR.Contains(n.OverlayIP) {
				return fmt.Errorf("netmap: %s overlay IP %s outside %s", n.Name, n.OverlayIP, m.OverlayCIDR)
			}
		}
	}
	return nil
}

// PEMHash returns the hex SHA-384 of a PEM string (CA and certificate
// fingerprints exchanged between agent and control server).
func PEMHash(pem string) string {
	if pem == "" {
		return ""
	}
	h := sha512.Sum384([]byte(pem))
	return hex.EncodeToString(h[:])
}

// SameKey reports an error unless both PEM certificates carry the same public
// key. An agent accepts a renewed certificate only if it is for the key it
// already holds; anything else would lock the node out of the mesh.
func SameKey(oldPEM, newPEM string) error {
	spki := func(p string) ([]byte, error) {
		blk, _ := pem.Decode([]byte(p))
		if blk == nil {
			return nil, fmt.Errorf("no PEM certificate")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		return c.RawSubjectPublicKeyInfo, nil
	}
	a, err := spki(oldPEM)
	if err != nil {
		return fmt.Errorf("current certificate: %w", err)
	}
	b, err := spki(newPEM)
	if err != nil {
		return fmt.Errorf("new certificate: %w", err)
	}
	if !bytes.Equal(a, b) {
		return fmt.Errorf("new certificate is for a different key")
	}
	return nil
}

// CertNotAfter returns a PEM certificate's expiry time.
func CertNotAfter(certPEM string) (time.Time, error) {
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return time.Time{}, fmt.Errorf("no PEM certificate")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return c.NotAfter, nil
}

// SortedPeers returns peers ordered by name (stable config output).
func (m *NetMap) SortedPeers() []Node {
	p := append([]Node(nil), m.Peers...)
	sort.Slice(p, func(i, j int) bool { return p[i].Name < p[j].Name })
	return p
}

// Load reads a netmap from a JSON file.
func Load(path string) (*NetMap, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m NetMap
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, m.Validate()
}
