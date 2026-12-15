// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package control implements the coordination server: an ML-DSA-87 CA,
// overlay address allocation, ACL-filtered netmaps, and a small HTTP API that
// is only ever exposed on the control node's overlay address, i.e. inside
// CNSA 2.0 IPsec tunnels. The API therefore needs no TLS of its own and the
// whole system has exactly one cryptographic boundary: strongSwan + the
// OpenSSL FIPS provider.
package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// ACL allows SAs between any node matching Src and any node matching Dst
// (bidirectional at the SA level; port-level filtering is a roadmap item).
// Selectors: "*", a node name, "tag:<t>", "user:<u>" or "group:<g>".
type ACL struct {
	Name string   `json:"name,omitempty"`
	Src  []string `json:"src"`
	Dst  []string `json:"dst"`
	// Ports, when set, makes the rule one-way and service-specific: Src may
	// open these services on Dst ("tcp/22", "udp/161", "tcp/8000-8100",
	// "icmp"); replies flow back. Without Ports the pair may exchange
	// anything, both ways.
	Ports []string `json:"ports,omitempty"`
}

// validate checks a rule and normalises its ports.
func (a *ACL) validate() error {
	if len(a.Src) == 0 || len(a.Dst) == 0 {
		return errors.New("acl needs --src and --dst")
	}
	if err := validateSelectors(append(append([]string{}, a.Src...), a.Dst...)); err != nil {
		return err
	}
	if len(a.Ports) > 0 {
		p, err := netmap.NormPorts(a.Ports)
		if err != nil {
			return err
		}
		a.Ports = p
	}
	return nil
}

// Revocation records a revoked certificate (a removed device's, or one an
// operator revoked). Serial is empty in entries from before CRLs existed.
type Revocation struct {
	Name     string    `json:"name"`
	Subject  string    `json:"subject"`
	At       time.Time `json:"at"`
	Serial   string    `json:"serial,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

// State is persisted as state.json in the state directory.
type State struct {
	Org     string                  `json:"org"`
	CIDR    netip.Prefix            `json:"cidr"`
	Control string                  `json:"control"`
	Nodes   map[string]*netmap.Node `json:"nodes"`
	ACLs    []ACL                   `json:"acls,omitempty"`
	Revoked []Revocation            `json:"revoked,omitempty"`
	Issued  []IssuedCert            `json:"issued,omitempty"`
	// CRLNumber is the number of the last CRL issued.
	CRLNumber int `json:"crl_number,omitempty"`
	// ControlPort is the control API's TCP port on the control node's overlay
	// address (0 = DefaultControlPort). Every netmap carries it.
	ControlPort int `json:"control_port,omitempty"`
	// Rollover is set while the root CA is being replaced (rollover.go).
	Rollover *Rollover         `json:"rollover,omitempty"`
	Users    map[string]*User  `json:"users,omitempty"`
	Groups   map[string]*Group `json:"groups,omitempty"`
	Owners   map[string]string `json:"owners,omitempty"` // device -> user
	Version  int               `json:"version"`

	dir string
	ssl ossl.Tool
}

var (
	nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tagRE  = regexp.MustCompile(`^tag:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	orgRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .-]{0,62}$`)
)

// ValidateName checks a node name (also used as a file name and CN).
func ValidateName(n string) error {
	if !nameRE.MatchString(n) {
		return fmt.Errorf("invalid node name %q: use 1-63 chars of a-z, 0-9 and '-'", n)
	}
	return nil
}

func validateSelectors(sels []string) error {
	for _, s := range sels {
		if s == "*" || nameRE.MatchString(s) || tagRE.MatchString(s) || groupRE.MatchString(s) ||
			(strings.HasPrefix(s, "user:") && userRE.MatchString(strings.TrimPrefix(s, "user:"))) {
			continue
		}
		return fmt.Errorf("invalid ACL selector %q (use *, a device name, tag:<name>, user:<name> or group:<name>)", s)
	}
	return nil
}

// ValidateEndpoint accepts an IP address or IP:port.
func ValidateEndpoint(e string) error {
	if _, err := netip.ParseAddrPort(e); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(e); err == nil {
		return nil
	}
	return fmt.Errorf("invalid endpoint %q: want IP or IP:port", e)
}

func (s *State) path(f string) string { return filepath.Join(s.dir, f) }

// Init creates a new state directory, the root CA and the control node.
func Init(dir, org, controlName string, cidr netip.Prefix, controlEndpoints []string, ikePort int, tool ossl.Tool) (*State, error) {
	if err := ValidateName(controlName); err != nil {
		return nil, err
	}
	if !orgRE.MatchString(org) {
		return nil, fmt.Errorf("invalid org %q", org)
	}
	if !cidr.Addr().Is4() || cidr.Bits() > 24 || cidr.Bits() < 8 {
		return nil, fmt.Errorf("overlay CIDR %s: use an IPv4 prefix between /8 and /24", cidr)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err == nil {
		return nil, errors.New("state already initialised")
	}
	if err := os.MkdirAll(filepath.Join(dir, "issued"), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	s := &State{Org: org, CIDR: cidr.Masked(), Control: controlName, Nodes: map[string]*netmap.Node{}, dir: dir, ssl: tool}
	if err := tool.GenMLDSA87(s.path("ca.key")); err != nil {
		return nil, err
	}
	if err := tool.SelfSignCA(s.path("ca.key"), fmt.Sprintf("/O=%s/CN=%s Root CA", org, org), 3650, s.path("ca.pem")); err != nil {
		return nil, err
	}
	// The control node is a regular mesh member whose key lives here.
	selfDir := s.path("self")
	if err := os.MkdirAll(selfDir, 0o700); err != nil {
		return nil, err
	}
	if err := tool.GenMLDSA87(filepath.Join(selfDir, "node.key")); err != nil {
		return nil, err
	}
	if err := tool.CSR(filepath.Join(selfDir, "node.key"), "/CN="+controlName, filepath.Join(selfDir, "node.csr")); err != nil {
		return nil, err
	}
	if _, err := s.Sign(filepath.Join(selfDir, "node.csr"), controlName, controlEndpoints, []string{"tag:control"}, ikePort); err != nil {
		return nil, err
	}
	return s, s.RefreshCRL() // an empty CRL from the start
}

// Open loads an existing state directory.
func Open(dir string, tool ossl.Tool) (*State, error) {
	s := &State{dir: dir, ssl: tool}
	return s, s.reload()
}

func (s *State) reload() error {
	b, err := os.ReadFile(s.path("state.json"))
	if err != nil {
		return err
	}
	fresh := State{}
	if err := json.Unmarshal(b, &fresh); err != nil {
		return fmt.Errorf("state.json: %w", err)
	}
	if fresh.Nodes == nil {
		fresh.Nodes = map[string]*netmap.Node{}
	}
	fresh.dir, fresh.ssl = s.dir, s.ssl
	*s = fresh
	return nil
}

// mutate runs fn under the state lock on freshly loaded state and saves.
func (s *State) mutate(fn func() error) error {
	unlock, err := lockFile(s.path("state.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := os.Stat(s.path("state.json")); err == nil {
		if err := s.reload(); err != nil {
			return err
		}
	}
	if err := fn(); err != nil {
		return err
	}
	return s.save()
}

// DefaultControlPort is the control API port unless one is configured.
const DefaultControlPort = 8080

// APIPort returns the control API's TCP port.
func (s *State) APIPort() int {
	if s.ControlPort == 0 {
		return DefaultControlPort
	}
	return s.ControlPort
}

// SetControlPort moves the control API to another port. Devices learn it from
// their next netmap, which they fetch from the old port: change it before
// enrolling devices, or give enrolled ones a fresh bundle (pqmesh-control
// netmap) or pqmeshd --control-port.
func (s *State) SetControlPort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("control port %d out of range 1-65535", p)
	}
	return s.mutate(func() error {
		s.ControlPort = p
		if p == DefaultControlPort {
			s.ControlPort = 0
		}
		return nil
	})
}

func (s *State) save() error {
	s.Version++
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path("state.json.tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path("state.json"))
}

func (s *State) allocIP() (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	for _, n := range s.Nodes {
		used[n.OverlayIP] = true
	}
	a := s.CIDR.Addr().Next() // skip the network address
	for s.CIDR.Contains(a) {
		if !used[a] && s.CIDR.Contains(a.Next()) { // skip the broadcast address
			return a, nil
		}
		a = a.Next()
	}
	return netip.Addr{}, errors.New("overlay CIDR exhausted")
}

// Subject returns the strongSwan-formatted DN for a node.
func (s *State) Subject(name string) string { return fmt.Sprintf("O=%s, CN=%s", s.Org, name) }

// Sign approves a node: issues its ML-DSA-87 certificate from its CSR and
// assigns an overlay address. Approval is an explicit operator action
// (out-of-band enrolment, see docs/OPERATIONS.md).
func (s *State) Sign(csr, name string, endpoints, tags []string, ikePort int) (*netmap.Node, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	for _, t := range tags {
		if !tagRE.MatchString(t) {
			return nil, fmt.Errorf("invalid tag %q: want tag:<name>", t)
		}
	}
	for _, e := range endpoints {
		if err := ValidateEndpoint(e); err != nil {
			return nil, err
		}
	}
	if ikePort < 0 || ikePort > 65535 {
		return nil, fmt.Errorf("invalid IKE port %d", ikePort)
	}
	if err := checkCSR(csr); err != nil {
		return nil, err
	}
	if err := s.checkCAKey(); err != nil {
		return nil, err
	}
	var n *netmap.Node
	err := s.mutate(func() error {
		if _, ok := s.Nodes[name]; ok {
			return fmt.Errorf("node %q already exists", name)
		}
		ip, err := s.allocIP()
		if err != nil {
			return err
		}
		out := s.path(filepath.Join("issued", name+".pem"))
		sans := []string{"DNS:" + name + "." + sanitizeDNS(s.Org) + ".mesh", "IP:" + ip.String()}
		caKey, caCert := s.signingCA()
		if err := s.ssl.SignNode(caKey, caCert, csr,
			fmt.Sprintf("/O=%s/CN=%s", s.Org, name), sans, CertLifetimeDays, out); err != nil {
			return err
		}
		certPEM, err := os.ReadFile(out)
		if err != nil {
			return err
		}
		n = &netmap.Node{Name: name, OverlayIP: ip, Endpoints: endpoints, IKEPort: ikePort,
			Subject: s.Subject(name), CertPEM: string(certPEM), Tags: tags}
		s.Nodes[name] = n
		return s.recordIssued(name, string(certPEM))
	})
	return n, err
}

func sanitizeDNS(org string) string {
	b := []byte{}
	for _, c := range []byte(org) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b = append(b, c)
		case c >= 'A' && c <= 'Z':
			b = append(b, c+32)
		default:
			b = append(b, '-')
		}
	}
	return string(b)
}

// CertLifetimeDays is the validity of node certificates.
const CertLifetimeDays = 397

// Renew re-issues a node's certificate for the key it already has (same
// subject and SANs, new serial and validity) and bumps the netmap version, so
// the node's agent picks it up through its long-poll. Nothing has to be done
// on the node.
func (s *State) Renew(name string) error {
	return s.mutate(func() error { return s.renewLocked(name) })
}

func (s *State) renewLocked(name string) error {
	if err := s.checkCAKey(); err != nil {
		return err
	}
	n, ok := s.Nodes[name]
	if !ok {
		return fmt.Errorf("no node %q", name)
	}
	out := s.path(filepath.Join("issued", name+".pem"))
	sans := []string{"DNS:" + name + "." + sanitizeDNS(s.Org) + ".mesh", "IP:" + n.OverlayIP.String()}
	tmp := out + ".new"
	caKey, caCert := s.signingCA()
	if err := s.ssl.RenewNode(caKey, caCert, n.CertPEM,
		fmt.Sprintf("/O=%s/CN=%s", s.Org, name), sans, CertLifetimeDays, tmp); err != nil {
		return err
	}
	certPEM, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	if err := netmap.SameKey(n.CertPEM, string(certPEM)); err != nil {
		return err
	}
	if err := os.Rename(tmp, out); err != nil {
		return err
	}
	n.CertPEM = string(certPEM)
	return s.recordIssued(name, n.CertPEM)
}

// RenewDue renews every node certificate that expires within `before` and
// returns the names it renewed.
func (s *State) RenewDue(before time.Duration) ([]string, error) {
	var done []string
	due := func() []string {
		var names []string
		for _, name := range s.SortedNames() {
			if na, err := netmap.CertNotAfter(s.Nodes[name].CertPEM); err == nil && time.Until(na) < before {
				names = append(names, name)
			}
		}
		return names
	}
	if len(due()) == 0 {
		return nil, nil
	}
	err := s.mutate(func() error {
		for _, name := range due() {
			if err := s.renewLocked(name); err != nil {
				return fmt.Errorf("renew %s: %w", name, err)
			}
			done = append(done, name)
		}
		return nil
	})
	return done, err
}

// Remove deletes a node from the mesh and revokes its certificates. Every
// peer unloads its connection (and terminates any SA) and loads the new CRL
// on its next netmap poll.
func (s *State) Remove(name string) error {
	return s.mutate(func() error {
		n, ok := s.Nodes[name]
		if !ok {
			return fmt.Errorf("unknown node %q", name)
		}
		if name == s.Control {
			return errors.New("refusing to remove the control node")
		}
		// revoke every unexpired certificate it was ever issued (renewals
		// keep the key, so older certificates would still authenticate it)
		s.revokeLocked(name, n.Subject, "cessationOfOperation", s.liveSerials(name))
		delete(s.Nodes, name)
		delete(s.Owners, name)
		return s.writeCRLLocked()
	})
}

// UpdateEndpoints records a node's currently reachable underlay endpoints.
func (s *State) UpdateEndpoints(name string, eps []string) error {
	for _, e := range eps {
		if err := ValidateEndpoint(e); err != nil {
			return err
		}
	}
	if len(eps) > 16 {
		return errors.New("too many endpoints")
	}
	return s.mutate(func() error {
		n, ok := s.Nodes[name]
		if !ok {
			return fmt.Errorf("unknown node %q", name)
		}
		if equal(n.Endpoints, eps) {
			s.Version-- // no change: don't bump the netmap version
			return nil
		}
		n.Endpoints = eps
		return nil
	})
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// AddACL appends an ACL rule.
func (s *State) AddACL(a ACL) error {
	if err := a.validate(); err != nil {
		return err
	}
	return s.mutate(func() error { s.ACLs = append(s.ACLs, a); return nil })
}

// ClearACLs removes all rules: every device is isolated again (it can only
// reach the control node).
func (s *State) ClearACLs() error {
	return s.mutate(func() error { s.ACLs = nil; return nil })
}

// Allowed reports whether a and b may have an SA. Default deny: devices and
// users are isolated from each other unless a rule allows the pair. Everybody
// may reach the control node (that is the control channel). A full mesh is
// the rule "* <-> *".
func (s *State) Allowed(a, b *netmap.Node) bool {
	ok, _ := s.Access(a, b)
	return ok
}

// Access reports whether a and b may have an SA and, if only some services
// are allowed, which: ports.To are what a may open on b, ports.From what b
// may open on a. A rule without ports between the pair (either way), or
// either side being the control node, allows everything (ports == nil).
func (s *State) Access(a, b *netmap.Node) (bool, *netmap.PortRules) {
	if a.Name == s.Control || b.Name == s.Control {
		return true, nil
	}
	var to, from []string
	for _, r := range s.ACLs {
		ab := s.anyMatch(r.Src, a) && s.anyMatch(r.Dst, b)
		ba := s.anyMatch(r.Src, b) && s.anyMatch(r.Dst, a)
		if !ab && !ba {
			continue
		}
		if len(r.Ports) == 0 {
			return true, nil
		}
		if ab {
			to = append(to, r.Ports...)
		}
		if ba {
			from = append(from, r.Ports...)
		}
	}
	if len(to)+len(from) == 0 {
		return false, nil
	}
	to, _ = netmap.NormPorts(to)
	from, _ = netmap.NormPorts(from)
	return true, &netmap.PortRules{To: to, From: from}
}

// NetMapFor builds the ACL-filtered netmap for one node.
func (s *State) NetMapFor(name string) (*netmap.NetMap, error) {
	self, ok := s.Nodes[name]
	if !ok {
		return nil, fmt.Errorf("unknown node %q", name)
	}
	ca, err := os.ReadFile(s.path("ca.pem"))
	if err != nil {
		return nil, err
	}
	m := &netmap.NetMap{Version: s.Version, Self: *self, CAPEM: string(ca), OverlayCIDR: s.CIDR, CRLPEM: s.CRLPEM()}
	if s.Rollover != nil {
		next, err := os.ReadFile(s.path(nextCA))
		if err != nil {
			return nil, err
		}
		m.NextCAPEM = string(next)
		if b, err := os.ReadFile(s.path(nextCRL)); err == nil {
			m.NextCRLPEM = string(b)
		}
	}
	if c, ok := s.Nodes[s.Control]; ok {
		m.ControlOverlayIP = c.OverlayIP
	}
	m.ControlPort = s.ControlPort
	for _, pn := range s.SortedNames() {
		p := s.Nodes[pn]
		if pn == name {
			continue
		}
		ok, ports := s.Access(self, p)
		if !ok {
			continue
		}
		peer := *p
		peer.CertPEM = "" // peers are authenticated via the CA, not pinned certs
		peer.Ports = ports
		m.Peers = append(m.Peers, peer)
	}
	return m, m.Validate()
}

// SortedNames returns node names in order.
func (s *State) SortedNames() []string {
	names := make([]string, 0, len(s.Nodes))
	for n := range s.Nodes {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// NodeByOverlayIP finds the node owning an overlay address.
func (s *State) NodeByOverlayIP(ip netip.Addr) (*netmap.Node, bool) {
	for _, n := range s.Nodes {
		if n.OverlayIP == ip.Unmap() {
			return n, true
		}
	}
	return nil, false
}
