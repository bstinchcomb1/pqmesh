// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package agent applies a NetMap to the local charon over VICI and keeps it
// in sync with the control server.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/swancfg"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

// AdapterName is the name of pqmesh's network adapter on Windows.
const AdapterName = "pqmesh"

// Agent holds the node's local configuration.
type Agent struct {
	VICI    string // VICI URI
	KeyPath string // ML-DSA-87 private key (PKCS#8 PEM, seed-only)
	Opts    swancfg.Options
	Log     *slog.Logger

	// dial backoff per kept-up connection (EnsureUp)
	dials map[string]*dialState
	// childSig: per connection, a fingerprint of its CHILD_SA selectors as
	// last applied (persisted next to the key, so a restarted agent still
	// notices an access-rule change).
	childSig map[string]string
	// noMediation: charon refused a mediation connection (built without
	// the Mediation Extension), so this agent stopped asking for them
	noMediation atomic.Bool
}

// opts is Opts as the agent uses it: without mediation once charon refused it.
// Apply, the heal loop and the endpoint loop run concurrently.
func (a *Agent) opts() swancfg.Options {
	o := a.Opts
	o.Mediation = o.Mediation && !a.noMediation.Load()
	return o
}

// Mediation reports whether this node asks for hole punching: what it
// reports to the control server.
func (a *Agent) Mediation() bool { return a.opts().Mediation }

type dialState struct {
	next  time.Time
	delay time.Duration
}

// Backoff for redialling a kept-up peer that keeps refusing (for example it
// does not know this node yet, or a misconfiguration): 2 s doubling to 5 min,
// so a cellular link is not spent on handshakes that cannot succeed.
const (
	dialBackoffMin = 2 * time.Second
	dialBackoffMax = 5 * time.Minute
)

func (a *Agent) log() *slog.Logger {
	if a.Log == nil {
		return slog.Default()
	}
	return a.Log
}

// Apply loads the key, CA, and one connection per peer; it terminates and
// unloads pqmesh connections for peers that disappeared from the netmap.
func (a *Agent) Apply(m *netmap.NetMap) error {
	if err := m.Validate(); err != nil {
		return err
	}
	c, err := vici.Dial(a.VICI)
	if err != nil {
		return fmt.Errorf("connect to charon: %w", err)
	}
	defer c.Close()

	key, err := os.ReadFile(a.KeyPath)
	if err != nil {
		return err
	}
	if _, err := c.Command("load-key", vici.NewMessage().Set("type", "any").Set("data", string(key))); err != nil {
		return fmt.Errorf("load-key: %w", err)
	}
	if _, err := c.Command("load-cert", vici.NewMessage().Set("type", "X509").Set("flag", "CA").Set("data", m.CAPEM)); err != nil {
		return fmt.Errorf("load-cert CA: %w", err)
	}
	if m.NextCAPEM != "" { // CA rollover: the new CA is trusted too
		if _, err := c.Command("load-cert", vici.NewMessage().Set("type", "X509").Set("flag", "CA").Set("data", m.NextCAPEM)); err != nil {
			return fmt.Errorf("load-cert next CA: %w", err)
		}
	}
	for _, crl := range []string{m.CRLPEM, m.NextCRLPEM} { // charon's revocation plugin checks peers against them
		if crl == "" {
			continue
		}
		if _, err := c.Command("load-cert", vici.NewMessage().Set("type", "X509_CRL").Set("data", crl)); err != nil {
			return fmt.Errorf("load-cert CRL: %w", err)
		}
	}

	want := swancfg.Conns(m, a.opts())
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	// Close CHILD_SAs the new configuration no longer allows before loading
	// it: closing an SA removes its routes, and doing that after the new
	// trap policies are in place would remove theirs too.
	a.closeStaleChildren(c, want, netmap.PEMHash(m.CAPEM))
	for _, name := range names {
		if _, err := c.Command("load-conn", vici.NewMessage().Set(name, want[name])); err != nil {
			if a.opts().Mediation && want[name].Str("mediation")+want[name].Str("mediated_by") != "" {
				// a charon built without the Mediation Extension rejects
				// these options: carry on without hole punching
				a.log().Warn("charon refused a mediation connection; hole punching is off", "conn", name, "err", err)
				a.noMediation.Store(true)
				return a.Apply(m)
			}
			return fmt.Errorf("load-conn %s: %w", name, err)
		}
	}

	have, err := c.Command("get-conns", nil)
	if err != nil {
		return fmt.Errorf("get-conns: %w", err)
	}
	for _, name := range have.List("conns") {
		if strings.HasPrefix(name, swancfg.ConnPrefix) && want[name] == nil {
			// unload-conn leaves established SAs alone: close them first.
			_, _ = c.Command("terminate", vici.NewMessage().Set("ike", name).Set("force", "yes").Set("timeout", "-1"))
			if _, err := c.Command("unload-conn", vici.NewMessage().Set("name", name)); err != nil {
				return fmt.Errorf("unload-conn %s: %w", name, err)
			}
			a.log().Info("removed peer", "conn", name)
		}
	}
	a.log().Info("applied netmap", "version", m.Version, "self", m.Self.Name, "overlay", m.Self.OverlayIP.String(), "peers", len(m.Peers))
	return nil
}

// Disconnect closes every pqmesh tunnel and unloads the connections, so
// nothing is dialled or accepted until the next Apply. Other connections in
// charon are left alone.
func (a *Agent) Disconnect() error {
	c, err := vici.Dial(a.VICI)
	if err != nil {
		return fmt.Errorf("connect to charon: %w", err)
	}
	defer c.Close()
	have, err := c.Command("get-conns", nil)
	if err != nil {
		return fmt.Errorf("get-conns: %w", err)
	}
	for _, name := range have.List("conns") {
		if !strings.HasPrefix(name, swancfg.ConnPrefix) {
			continue
		}
		_, _ = c.Command("terminate", vici.NewMessage().Set("ike", name).Set("force", "yes").Set("timeout", "-1"))
		if _, err := c.Command("unload-conn", vici.NewMessage().Set("name", name)); err != nil {
			return fmt.Errorf("unload-conn %s: %w", name, err)
		}
	}
	a.log().Info("disconnected: every pqmesh connection unloaded")
	return nil
}

// Missing reports desired connections that charon does not currently have
// (charon restarted, or an operator ran `swanctl --load-conns`, which unloads
// every connection not in its own files).
func (a *Agent) Missing(m *netmap.NetMap) ([]string, error) {
	c, err := vici.Dial(a.VICI)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	have, err := c.Command("get-conns", nil)
	if err != nil {
		return nil, err
	}
	loaded := map[string]bool{}
	for _, n := range have.List("conns") {
		loaded[n] = true
	}
	var miss []string
	for name := range swancfg.Conns(m, a.opts()) {
		if !loaded[name] {
			miss = append(miss, name)
		}
	}
	sort.Strings(miss)
	return miss, nil
}

// EnsureUp dials every kept-up peer (swancfg.KeptUp) that has no IKE_SA,
// established or in progress. charon itself redials after a dead-peer timeout
// or a close; this covers the first dial and anything charon gave up on. It
// returns the connections it started.
func (a *Agent) EnsureUp(m *netmap.NetMap) ([]string, error) {
	var want []string
	children := map[string][]string{}
	for _, p := range m.SortedPeers() {
		if swancfg.KeptUp(m, p, a.opts()) {
			name := swancfg.ConnName(p.Name)
			want = append(want, name)
			if a.Opts.NoTrap {
				// no trap brings the other children up on demand
				children[name] = swancfg.ChildNames(m, p)
			} else {
				children[name] = []string{swancfg.FirstChild(m, p)}
			}
		}
	}
	for name, conn := range swancfg.Conns(m, a.opts()) {
		if conn.Str("mediation") == "yes" && conn.Str("keyingtries") == "0" {
			want = append(want, name) // the device's mediation IKE_SA: no CHILD_SA
			children[name] = []string{""}
		}
	}
	if len(want) == 0 {
		return nil, nil
	}
	c, err := vici.Dial(a.VICI)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	evs, err := c.Streamed("list-sas", "list-sa", vici.NewMessage().Set("noblock", "yes"))
	if err != nil {
		return nil, err
	}
	have, up := map[string]bool{}, map[string]bool{}
	kids := map[string]map[string]bool{} // conn -> CHILD_SA names present
	for _, ev := range evs {
		for _, k := range ev.Keys() {
			have[k] = true
			s := ev.Sub(k)
			if s == nil {
				continue
			}
			if s.Str("state") == "ESTABLISHED" {
				up[k] = true
			}
			if ch := s.Sub("child-sas"); ch != nil {
				for _, id := range ch.Keys() {
					if kids[k] == nil {
						kids[k] = map[string]bool{}
					}
					kids[k][ch.Sub(id).Str("name")] = true
				}
			}
		}
	}
	if a.dials == nil {
		a.dials = map[string]*dialState{}
	}
	now := time.Now()
	var started []string
	// dial starts child on conn unless a recent attempt is still backing off.
	dial := func(key, conn, child string) error {
		ds := a.dials[key]
		if ds != nil && now.Before(ds.next) {
			return nil
		}
		if ds == nil {
			ds = &dialState{delay: dialBackoffMin}
			a.dials[key] = ds
		} else {
			ds.delay = min(2*ds.delay, dialBackoffMax)
		}
		ds.next = now.Add(ds.delay)
		// timeout -1: return at once, charon carries on (and retries).
		req := vici.NewMessage().Set("ike", conn).Set("timeout", "-1").Set("init-limits", "no")
		if child != "" {
			req.Set("child", child)
		}
		if _, err := c.Command("initiate", req); err != nil {
			return fmt.Errorf("initiate %s: %w", conn, err)
		}
		started = append(started, conn)
		return nil
	}
	for _, name := range want {
		if up[name] {
			delete(a.dials, name) // healthy: next failure starts from the minimum again
			// without traps, bring up any child that is missing
			for _, ch := range children[name][1:] {
				key := name + "/" + ch
				if kids[name][ch] {
					delete(a.dials, key)
					continue
				}
				if err := dial(key, name, ch); err != nil {
					return started, err
				}
			}
			continue
		}
		if have[name] {
			continue
		}
		if err := dial(name, name, children[name][0]); err != nil {
			return started, err
		}
	}
	return started, nil
}

// UsesLibipsec reports whether charon's IPsec backend is userspace libipsec.
func (a *Agent) UsesLibipsec() (bool, error) {
	c, err := vici.Dial(a.VICI)
	if err != nil {
		return false, err
	}
	defer c.Close()
	st, err := c.Command("stats", nil)
	if err != nil {
		return false, err
	}
	for _, p := range st.List("plugins") {
		if p == "kernel-libipsec" {
			return true, nil
		}
	}
	return false, nil
}

// LocalEndpoints lists this host's usable underlay addresses: global and
// private unicast, excluding loopback, link-local, the overlay range, and
// container/tunnel interfaces.
func LocalEndpoints(overlay netip.Prefix) []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var v4, v6 []string
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(ifc.Name, "ipsec") || strings.HasPrefix(ifc.Name, "docker") ||
			strings.HasPrefix(ifc.Name, "veth") || strings.HasPrefix(ifc.Name, "br-") || strings.HasPrefix(ifc.Name, "utun") {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			pfx, err := netip.ParsePrefix(ad.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr().Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || (overlay.IsValid() && overlay.Contains(ip)) {
				continue
			}
			if ip.Is4() {
				v4 = append(v4, ip.String())
			} else {
				v6 = append(v6, ip.String())
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return append(v4, v6...)
}

func controlURL(m *netmap.NetMap, port int, path string) string {
	if m.ControlPort != 0 {
		port = m.ControlPort // the control server says where it listens
	}
	return fmt.Sprintf("http://%s%s", netip.AddrPortFrom(m.ControlOverlayIP, uint16(port)), path)
}

// httpClient talks to the control API through the tunnel. Requests carry
// their own deadlines (long-polls are held by the server for minutes). The
// default transport keeps the connection open between polls and asks for
// gzip, so an idle cellular node pays for one small request per wait period.
var httpClient = &http.Client{}

// ReportTimeout bounds an endpoint report (allows for a slow cellular link).
const ReportTimeout = 20 * time.Second

// Fetch long-polls the control API (through the tunnel) for a netmap newer
// than m.Version. The server holds the request for up to wait; it returns
// (nil, nil) when nothing changed. With wait == 0 it is a plain conditional
// fetch. The agent proves it already holds the CA and its own certificate
// (SHA-384 fingerprints), so the server leaves those ~20 KB of PEM out.
func Fetch(ctx context.Context, m *netmap.NetMap, port int, wait time.Duration) (*netmap.NetMap, error) {
	q := url.Values{}
	q.Set("known", strconv.Itoa(m.Version))
	q.Set("wait", strconv.Itoa(int(wait/time.Second)))
	q.Set("ca", netmap.PEMHash(m.CAPEM))
	q.Set("cert", netmap.PEMHash(m.Self.CertPEM))
	for param, pem := range map[string]string{"crl": m.CRLPEM, "next": m.NextCAPEM, "nextcrl": m.NextCRLPEM} {
		if pem != "" {
			q.Set(param, netmap.PEMHash(pem))
		}
	}
	u := controlURL(m, port, "/v1/netmap?"+q.Encode())
	ctx, cancel := context.WithTimeout(ctx, wait+30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, resp.Body) // keep the connection reusable
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("%s: %s: %s", u, resp.Status, bytes.TrimSpace(b))
	}
	var nm netmap.NetMap
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&nm); err != nil {
		return nil, err
	}
	if nm.Self.Name != m.Self.Name || nm.Self.OverlayIP != m.Self.OverlayIP {
		return nil, fmt.Errorf("control returned a netmap for %s/%s, expected %s/%s",
			nm.Self.Name, nm.Self.OverlayIP, m.Self.Name, m.Self.OverlayIP)
	}
	if nm.CAPEM == "" { // compact form: must name the CA we already pin
		if nm.CASHA384 == "" || nm.CASHA384 != netmap.PEMHash(m.CAPEM) {
			return nil, fmt.Errorf("control returned a different CA certificate: refusing (re-enrol to rotate the CA)")
		}
		nm.CAPEM = m.CAPEM
	}
	if nm.CAPEM != m.CAPEM {
		// The pinned CA changes only at the end of a rollover, and only to
		// the CA this node was told about at its start (over this same
		// authenticated channel).
		if m.NextCAPEM == "" || nm.CAPEM != m.NextCAPEM {
			return nil, fmt.Errorf("control returned a different CA certificate: refusing (not the announced rollover CA)")
		}
	}
	fill := func(pem *string, hash string, held, what string) error {
		if *pem == "" && hash != "" {
			if held == "" || hash != netmap.PEMHash(held) {
				return fmt.Errorf("control left out a %s this node does not hold", what)
			}
			*pem = held
		}
		return nil
	}
	if err := fill(&nm.NextCAPEM, nm.NextCASHA384, m.NextCAPEM, "rollover CA"); err != nil {
		return nil, err
	}
	if err := fill(&nm.NextCRLPEM, nm.NextCRLSHA384, m.NextCRLPEM, "rollover CRL"); err != nil {
		return nil, err
	}
	if nm.Self.CertPEM == "" {
		nm.Self.CertPEM = m.Self.CertPEM
	} else if nm.Self.CertPEM != m.Self.CertPEM {
		// A renewed certificate: accept it only for the key this node holds.
		if err := netmap.SameKey(m.Self.CertPEM, nm.Self.CertPEM); err != nil {
			return nil, fmt.Errorf("control sent a new certificate for this node: %w; refusing", err)
		}
	}
	if nm.CRLPEM == "" && nm.CRLSHA384 != "" { // compact: the CRL we already hold
		if m.CRLPEM == "" || nm.CRLSHA384 != netmap.PEMHash(m.CRLPEM) {
			return nil, fmt.Errorf("control left out a CRL this node does not hold")
		}
		nm.CRLPEM = m.CRLPEM
	}
	nm.CASHA384, nm.CRLSHA384, nm.NextCASHA384, nm.NextCRLSHA384 = "", "", "", ""
	return &nm, nm.Validate()
}

// ReportEndpoints tells the control server where this node can be reached.
func ReportEndpoints(ctx context.Context, m *netmap.NetMap, port int, eps []string, mediation bool) error {
	// no endpoints: leave the ones the control server has (an operator may
	// have set them) and report only the capability
	b, _ := json.Marshal(struct {
		Endpoints []string `json:"endpoints,omitempty"`
		Mediation bool     `json:"mediation"`
	}{eps, mediation})
	ctx, cancel := context.WithTimeout(ctx, ReportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, controlURL(m, port, "/v1/endpoints"), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("report endpoints: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	return nil
}

// PeerStatus summarises one peer for `pqmeshd status`.
type PeerStatus struct {
	Name, Overlay, Endpoint, State, Algorithms string
	Established                                time.Duration
	BytesIn, BytesOut                          string
}

// Status returns per-peer SA state from charon.
func (a *Agent) Status(m *netmap.NetMap) ([]PeerStatus, error) {
	c, err := vici.Dial(a.VICI)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	evs, err := c.Streamed("list-sas", "list-sa", vici.NewMessage().Set("noblock", "yes"))
	if err != nil {
		return nil, err
	}
	sas := map[string]*vici.Message{}
	for _, ev := range evs {
		for _, k := range ev.Keys() {
			if s := ev.Sub(k); s != nil && (sas[k] == nil || s.Str("state") == "ESTABLISHED") {
				sas[k] = s
			}
		}
	}
	var out []PeerStatus
	for _, p := range m.SortedPeers() {
		ps := PeerStatus{Name: p.Name, Overlay: p.OverlayIP.String(), State: "idle (on demand)", BytesIn: "-", BytesOut: "-"}
		if s := sas[swancfg.ConnName(p.Name)]; s != nil {
			ps.State = strings.ToLower(s.Str("state"))
			ps.Endpoint = s.Str("remote-host") + ":" + s.Str("remote-port")
			if s.Str("ake1") != "" {
				ps.Algorithms = fmt.Sprintf("%s-%s %s %s+%s", s.Str("encr-alg"), s.Str("encr-keysize"), s.Str("prf-alg"), s.Str("dh-group"), s.Str("ake1"))
			}
			var secs int
			fmt.Sscan(s.Str("established"), &secs)
			ps.Established = time.Duration(secs) * time.Second
			if ch := s.Sub("child-sas"); ch != nil {
				for _, k := range ch.Keys() {
					ps.BytesIn, ps.BytesOut = ch.Sub(k).Str("bytes-in"), ch.Sub(k).Str("bytes-out")
				}
			}
		}
		out = append(out, ps)
	}
	return out, nil
}

// childSignature fingerprints a connection's children: names, selectors and
// mode.
func childSignature(conn *vici.Message) string {
	var b strings.Builder
	if ch := conn.Sub("children"); ch != nil {
		for _, k := range ch.Keys() {
			c := ch.Sub(k)
			fmt.Fprintf(&b, "%s|%s|%s|%s;", k, c.Str("mode"), strings.Join(c.List("local_ts"), ","), strings.Join(c.List("remote_ts"), ","))
		}
	}
	return b.String()
}

func (a *Agent) sigPath() string { return filepath.Join(filepath.Dir(a.KeyPath), "children.json") }

// closeStaleChildren closes CHILD_SAs whose access no longer matches the
// configuration: a child that no longer exists, or every child of a
// connection whose selectors changed (an access rule gained or lost
// services). Established CHILD_SAs keep their selectors through rekeys, so
// without this a narrowed rule would only take effect at the next
// re-authentication. Closed children come back on demand (trap) or at once
// (kept-up), with the new selectors.
func (a *Agent) closeStaleChildren(c *vici.Client, want map[string]*vici.Message, caHash string) {
	if a.childSig == nil {
		a.childSig = map[string]string{}
		if b, err := os.ReadFile(a.sigPath()); err == nil {
			_ = json.Unmarshal(b, &a.childSig)
		}
	}
	// The end of a CA rollover: established IKE_SAs hold the old
	// configuration (old certificate, old CA) and would fail to
	// re-authenticate. Close them now, before the new configuration loads;
	// they come back at once (kept-up) or on the next packet.
	if old := a.childSig["#ca"]; old != "" && old != caHash {
		a.closeAll(c)
	}
	a.childSig["#ca"] = caHash
	changed := map[string]bool{}
	for name, conn := range want {
		sig := childSignature(conn)
		if old, ok := a.childSig[name]; ok && old != sig {
			changed[name] = true
		}
		a.childSig[name] = sig
	}
	for name := range a.childSig {
		if want[name] == nil && name != "#ca" {
			delete(a.childSig, name)
		}
	}
	if b, err := json.Marshal(a.childSig); err == nil {
		_ = os.WriteFile(a.sigPath(), b, 0o600)
	}
	evs, err := c.Streamed("list-sas", "list-sa", vici.NewMessage().Set("noblock", "yes"))
	if err != nil {
		return
	}
	for _, ev := range evs {
		for _, conn := range ev.Keys() {
			w := want[conn]
			ch := ev.Sub(conn).Sub("child-sas")
			if w == nil || ch == nil {
				continue
			}
			names := w.Sub("children")
			for _, k := range ch.Keys() {
				cs := ch.Sub(k)
				if !changed[conn] && names != nil && names.Sub(cs.Str("name")) != nil {
					continue
				}
				if id := cs.Str("uniqueid"); id != "" {
					// wait for the delete to finish (or 5 s): its routes go
					// with it, and must be gone before the new config loads
					_, _ = c.Command("terminate", vici.NewMessage().Set("child-id", id).Set("timeout", "5000"))
					a.log().Info("closed CHILD_SA after an access change", "conn", conn, "child", cs.Str("name"))
				}
			}
		}
	}
}

// closeAll closes every pqmesh IKE_SA (waiting up to 5 s for each).
func (a *Agent) closeAll(c *vici.Client) {
	evs, err := c.Streamed("list-sas", "list-sa", vici.NewMessage().Set("noblock", "yes"))
	if err != nil {
		return
	}
	for _, ev := range evs {
		for _, conn := range ev.Keys() {
			if !strings.HasPrefix(conn, swancfg.ConnPrefix) {
				continue
			}
			if id := ev.Sub(conn).Str("uniqueid"); id != "" {
				_, _ = c.Command("terminate", vici.NewMessage().Set("ike-id", id).Set("timeout", "5000"))
				a.log().Info("closed IKE_SA after a CA change", "conn", conn)
			}
		}
	}
}
