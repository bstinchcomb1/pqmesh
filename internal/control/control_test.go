// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/ikepcap"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// These tests drive the real OpenSSL FIPS provider (PQMESH_OPENSSL or
// /opt/pqmesh/openssl); they are skipped where it is not installed.
func tool(t *testing.T) ossl.Tool {
	t.Helper()
	tl := ossl.Default()
	if _, err := os.Stat(tl.Bin); err != nil {
		t.Skip("OpenSSL FIPS build not installed; run third_party/build-openssl.sh")
	}
	return tl
}

func csr(t *testing.T, tl ossl.Tool, name string) string {
	t.Helper()
	d := t.TempDir()
	if err := tl.GenMLDSA87(filepath.Join(d, "k")); err != nil {
		t.Fatal(err)
	}
	if err := tl.CSR(filepath.Join(d, "k"), "/CN="+name, filepath.Join(d, "c")); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(d, "c")
}

func initState(t *testing.T) (*State, ossl.Tool) {
	tl := tool(t)
	s, err := Init(filepath.Join(t.TempDir(), "st"), "acme", "control", netip.MustParsePrefix("100.96.0.0/12"), []string{"192.0.2.1"}, 0, tl)
	if err != nil {
		t.Fatal(err)
	}
	return s, tl
}

func TestInitSignNetmapCerts(t *testing.T) {
	s, tl := initState(t)
	n, err := s.Sign(csr(t, tl, "whatever"), "node-a", []string{"198.51.100.7:4511"}, []string{"tag:opengear"}, 4511)
	if err != nil {
		t.Fatal(err)
	}
	if n.OverlayIP.String() != "100.96.0.2" || n.Subject != "O=acme, CN=node-a" {
		t.Fatalf("node %+v", n)
	}
	// The CSR asked for CN=whatever: the CA must force the subject.
	der := pemDER(t, n.CertPEM)
	k, sig, subj, err := ikepcap.CertOIDs(der)
	if err != nil || k != cnsa2.OIDMLDSA87 || sig != cnsa2.OIDMLDSA87 || !strings.Contains(subj, "CN=node-a") {
		t.Fatalf("cert key=%s sig=%s subj=%s err=%v", k, sig, subj, err)
	}
	m, err := s.NetMapFor("node-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Peers) != 1 || m.Peers[0].Name != "control" || m.Peers[0].CertPEM != "" || !m.OverlayCIDR.IsValid() {
		t.Fatalf("netmap %+v", m)
	}
	ca, _ := os.ReadFile(filepath.Join(s.dir, "ca.key"))
	if fi, _ := os.Stat(filepath.Join(s.dir, "ca.key")); len(ca) == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatal("CA key missing or not 0600")
	}
}

func TestRejectsBadInput(t *testing.T) {
	s, tl := initState(t)
	c := csr(t, tl, "x")
	for _, name := range []string{"../evil", "UPPER", "a/b", "", strings.Repeat("a", 64), "-lead"} {
		if _, err := s.Sign(c, name, nil, nil, 0); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
	if _, err := s.Sign(c, "ok", nil, []string{"opengear"}, 0); err == nil {
		t.Error("tag without tag: prefix accepted")
	}
	if _, err := s.Sign(c, "ok", []string{"not-an-ip"}, nil, 0); err == nil {
		t.Error("bad endpoint accepted")
	}
	// A classical (P-384 ECDSA) CSR must be refused: the CA only issues ML-DSA-87.
	d := t.TempDir()
	if _, err := tl.Run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", filepath.Join(d, "ec.key")); err != nil {
		t.Fatal(err)
	}
	if err := tl.CSR(filepath.Join(d, "ec.key"), "/CN=ec", filepath.Join(d, "ec.csr")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(filepath.Join(d, "ec.csr"), "ec-node", nil, nil, 0); err == nil || !strings.Contains(err.Error(), "not ML-DSA-87") {
		t.Errorf("ECDSA CSR accepted (err=%v)", err)
	}
	if err := s.AddACL(ACL{Src: []string{"tag:a;rm"}, Dst: []string{"*"}}); err == nil {
		t.Error("bad ACL selector accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.dir), "evil.pem")); err == nil {
		t.Fatal("path traversal wrote outside the state dir")
	}
}

func TestACLRemoveAndConcurrency(t *testing.T) {
	s, tl := initState(t)
	var wg sync.WaitGroup
	for i, n := range []string{"srv-1", "srv-2", "og-1", "og-2"} {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			// independent State handles, like the CLI and the API server
			st, err := Open(s.dir, tl)
			if err != nil {
				t.Error(err)
				return
			}
			tag := "tag:server"
			if strings.HasPrefix(n, "og") {
				tag = "tag:opengear"
			}
			if _, err := st.Sign(csr(t, tl, n), n, nil, []string{tag}, 0); err != nil {
				t.Error(err)
			}
		}(i, n)
	}
	wg.Wait()
	s, _ = Open(s.dir, tl)
	seen := map[netip.Addr]bool{}
	for _, n := range s.Nodes {
		if seen[n.OverlayIP] {
			t.Fatalf("duplicate overlay IP %s", n.OverlayIP)
		}
		seen[n.OverlayIP] = true
	}
	if len(s.Nodes) != 5 {
		t.Fatalf("lost writes: %d nodes", len(s.Nodes))
	}
	if err := s.AddACL(ACL{Src: []string{"tag:server"}, Dst: []string{"tag:opengear"}}); err != nil {
		t.Fatal(err)
	}
	m, _ := s.NetMapFor("og-1")
	if names := peerNames(m); names != "control,srv-1,srv-2" {
		t.Fatalf("og-1 peers %s", names)
	}
	if err := s.Remove("srv-2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("control"); err == nil {
		t.Fatal("removed the control node")
	}
	m, _ = s.NetMapFor("og-1")
	if names := peerNames(m); names != "control,srv-1" || len(s.Revoked) != 1 {
		t.Fatalf("after remove: %s revoked=%d", names, len(s.Revoked))
	}
}

func TestServerAuthenticatesBySourceOverlayIP(t *testing.T) {
	s, tl := initState(t)
	if _, err := s.Sign(csr(t, tl, "a"), "node-a", nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	h := (&Server{Dir: s.dir, Tool: tl}).Handler()
	do := func(method, path, from string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.RemoteAddr = from
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do("GET", "/v1/netmap", "100.96.0.2:40000", nil)
	var m netmap.NetMap
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &m) != nil || m.Self.Name != "node-a" {
		t.Fatalf("netmap: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/v1/netmap", "192.0.2.99:40000", nil); w.Code != http.StatusForbidden {
		t.Fatalf("unknown caller got %d", w.Code)
	}
	if w := do("POST", "/v1/endpoints", "100.96.0.2:1", []byte(`{"endpoints":["203.0.113.5:4511"]}`)); w.Code != http.StatusNoContent {
		t.Fatalf("endpoints: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/v1/endpoints", "100.96.0.2:1", []byte(`{"endpoints":["$(reboot)"]}`)); w.Code != http.StatusBadRequest {
		t.Fatalf("bad endpoint accepted: %d", w.Code)
	}
	st, _ := Open(s.dir, tl)
	if got := st.Nodes["node-a"].Endpoints; len(got) != 1 || got[0] != "203.0.113.5:4511" {
		t.Fatalf("endpoints stored %v", got)
	}
}

func peerNames(m *netmap.NetMap) string {
	var n []string
	for _, p := range m.Peers {
		n = append(n, p.Name)
	}
	return strings.Join(n, ",")
}

func pemDER(t *testing.T, p string) []byte {
	t.Helper()
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		t.Fatal("no PEM certificate")
	}
	return blk.Bytes
}

// Long-poll: an unchanged netmap is answered with 304 and no body once the
// wait expires; a change made by the CLI (another process, via state.json)
// wakes the waiting request at once; the compact form leaves out the PEMs
// the agent already holds.
func TestServerLongPollAndCompactNetmap(t *testing.T) {
	s, tl := initState(t)
	if _, err := s.Sign(csr(t, tl, "a"), "node-a", []string{"192.0.2.2"}, nil, 0); err != nil {
		t.Fatal(err)
	}
	srv := &Server{Dir: s.dir, Tool: tl, WatchEvery: 20 * time.Millisecond}
	h := srv.Handler()
	get := func(path string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "100.96.0.2:40000"
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	full := get("/v1/netmap")
	var m netmap.NetMap
	if err := json.Unmarshal(full.Body.Bytes(), &m); err != nil || m.CAPEM == "" || m.Self.CertPEM == "" {
		t.Fatalf("full netmap: %v %d", err, full.Code)
	}
	v := strconv.Itoa(m.Version)

	// Unchanged: 304 after the wait, no body.
	t0 := time.Now()
	w := get("/v1/netmap?known=" + v + "&wait=1")
	if w.Code != http.StatusNotModified || w.Body.Len() != 0 || time.Since(t0) < 900*time.Millisecond {
		t.Fatalf("idle long-poll: %d, %d bytes after %s", w.Code, w.Body.Len(), time.Since(t0))
	}
	if w := get("/v1/netmap", "If-None-Match", `"v`+v+`"`); w.Code != http.StatusNotModified {
		t.Fatalf("conditional GET: %d", w.Code)
	}

	// A change while waiting answers within ~WatchEvery, long before the wait.
	go func() {
		time.Sleep(200 * time.Millisecond)
		st, _ := Open(s.dir, tl)
		_ = st.AddACL(ACL{Src: []string{"*"}, Dst: []string{"*"}})
	}()
	t0 = time.Now()
	if m.CRLPEM == "" {
		t.Fatal("full netmap has no CRL")
	}
	q := "&ca=" + netmap.PEMHash(m.CAPEM) + "&cert=" + netmap.PEMHash(m.Self.CertPEM) + "&crl=" + netmap.PEMHash(m.CRLPEM)
	w = get("/v1/netmap?known="+v+"&wait=30"+q, "Accept-Encoding", "gzip")
	if w.Code != http.StatusOK || time.Since(t0) > 5*time.Second {
		t.Fatalf("change not delivered promptly: %d after %s", w.Code, time.Since(t0))
	}
	if w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("netmap not gzip-encoded")
	}
	compact := w.Body.Len()
	zr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	var c netmap.NetMap
	if err := json.NewDecoder(zr).Decode(&c); err != nil {
		t.Fatal(err)
	}
	if c.Version == m.Version || c.CAPEM != "" || c.Self.CertPEM != "" || c.CRLPEM != "" || c.CASHA384 != netmap.PEMHash(m.CAPEM) || c.CRLSHA384 != netmap.PEMHash(m.CRLPEM) {
		t.Fatalf("compact netmap: v%d ca=%d cert=%d hash ok=%v", c.Version, len(c.CAPEM), len(c.Self.CertPEM), c.CASHA384 == netmap.PEMHash(m.CAPEM))
	}
	t.Logf("full netmap %d bytes; compact+gzip update %d bytes", full.Body.Len(), compact)

	// A wrong fingerprint gets the full PEMs (the agent then refuses a CA change).
	w = get("/v1/netmap?ca=00&cert=00")
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil || c.CAPEM == "" || c.Self.CertPEM == "" || c.CRLPEM == "" {
		t.Fatalf("mismatched fingerprints must get full PEMs: %v", err)
	}
}

// Renewal re-issues a certificate for the same key, under the same CA, with a
// new serial, bumps the netmap version, and RenewDue only touches due certs.
func TestRenewSameKey(t *testing.T) {
	s, tl := initState(t)
	n, err := s.Sign(csr(t, tl, "a"), "node-a", nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	old, v0 := n.CertPEM, s.Version
	if err := s.Renew("node-a"); err != nil {
		t.Fatal(err)
	}
	st, _ := Open(s.dir, tl)
	got := st.Nodes["node-a"].CertPEM
	if got == old || st.Version <= v0 {
		t.Fatalf("renewal did not change the certificate or version (v%d -> v%d)", v0, st.Version)
	}
	if err := netmap.SameKey(old, got); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(s.dir, "ca.pem")
	f := filepath.Join(t.TempDir(), "new.pem")
	if err := os.WriteFile(f, []byte(got), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := tl.Run("verify", "-CAfile", ca, f); err != nil || !strings.Contains(out, "OK") {
		t.Fatalf("renewed cert does not verify under the CA: %v %s", err, out)
	}
	if k, sig, _, err := ikepcap.CertOIDs(pemDER(t, got)); err != nil || k != cnsa2.OIDMLDSA87 || sig != cnsa2.OIDMLDSA87 {
		t.Fatalf("renewed cert is not ML-DSA-87: %s %s %v", k, sig, err)
	}
	if err := netmap.SameKey(old, st.Nodes["control"].CertPEM); err == nil {
		t.Fatal("SameKey accepted a different node's certificate")
	}

	if done, err := st.RenewDue(24 * time.Hour); err != nil || len(done) != 0 {
		t.Fatalf("nothing is due within a day: %v %v", done, err)
	}
	if done, err := st.RenewDue(400 * 24 * time.Hour); err != nil || len(done) != 2 {
		t.Fatalf("everything is due within 400 days: %v %v", done, err)
	}
}

// The control API port travels in every netmap, so devices follow a move;
// the default is left out (old agents and bundles stay as they were).
func TestControlPort(t *testing.T) {
	s, _ := initState(t)
	m, err := s.NetMapFor("control")
	if err != nil || m.ControlPort != 0 || s.APIPort() != DefaultControlPort {
		t.Fatalf("default: netmap port %d, api %d, %v", m.ControlPort, s.APIPort(), err)
	}
	if err := s.SetControlPort(70000); err == nil {
		t.Fatal("out-of-range port accepted")
	}
	if err := s.SetControlPort(7443); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(s.dir, s.ssl)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := s2.NetMapFor("control"); m.ControlPort != 7443 || s2.APIPort() != 7443 {
		t.Fatalf("after move: netmap port %d, api %d", m.ControlPort, s2.APIPort())
	}
	if err := s2.SetControlPort(DefaultControlPort); err != nil || s2.ControlPort != 0 {
		t.Fatalf("back to default: %d %v", s2.ControlPort, err)
	}
}

// Subnet routes: only a rule whose --dst names a network grants it, only the
// overlapping part, both ends learn the same grant (Routes on the client,
// Reach on the router), the router itself stays unreachable without a device
// rule, and split DNS goes only to devices that can reach its servers.
func TestRoutesAndDNS(t *testing.T) {
	s, tl := initState(t)
	for _, n := range []string{"site", "laptop", "other"} {
		if _, err := s.Sign(csr(t, tl, n), n, []string{"192.0.2.9"}, nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	lan := netip.MustParsePrefix("10.42.0.0/24")
	if err := s.SetRoutes("site", []netip.Prefix{netip.MustParsePrefix("10.42.0.7/24")}); err == nil {
		t.Fatal("route with host bits accepted")
	}
	if err := s.SetRoutes("site", []netip.Prefix{netip.MustParsePrefix("100.96.4.0/24")}); err == nil {
		t.Fatal("route inside the overlay accepted")
	}
	if err := s.SetRoutes("site", []netip.Prefix{lan}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRoutes("other", []netip.Prefix{netip.MustParsePrefix("10.42.0.128/25")}); err == nil {
		t.Fatal("overlapping routes on two routers accepted")
	}
	if err := s.AddACL(ACL{Src: []string{"laptop"}, Dst: []string{"10.42.0.0/25"}, Ports: []string{"tcp/443"}}); err == nil {
		t.Fatal("ports on a network rule accepted")
	}
	if err := s.AddACL(ACL{Src: []string{"*"}, Dst: []string{"*"}, Name: "devices"}); err != nil {
		t.Fatal(err)
	}
	m, _ := s.NetMapFor("laptop")
	for _, p := range m.Peers {
		if len(p.Routes) > 0 {
			t.Fatalf("'*' must not grant routes: %s %v", p.Name, p.Routes)
		}
	}
	if err := s.ClearACLs(); err != nil {
		t.Fatal(err)
	}
	if err := s.AddACL(ACL{Src: []string{"laptop"}, Dst: []string{"10.42.0.0/25"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDNS("corp.example.com", []netip.Addr{netip.MustParseAddr("10.42.0.53")}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDNS("far.example.com", []netip.Addr{netip.MustParseAddr("10.42.0.200")}); err != nil {
		t.Fatal(err)
	}
	m, err := s.NetMapFor("laptop")
	if err != nil {
		t.Fatal(err)
	}
	var site *netmap.Node
	for i := range m.Peers {
		if m.Peers[i].Name == "site" {
			site = &m.Peers[i]
		}
		if m.Peers[i].Name == "other" {
			t.Fatal("other is not reachable at all and must not be listed")
		}
	}
	if site == nil || !site.NoDevice || len(site.Routes) != 1 || site.Routes[0].String() != "10.42.0.0/25" {
		t.Fatalf("laptop's view of site: %+v", site)
	}
	if len(m.DNS) != 1 || m.DNS[0].Domain != "corp.example.com" {
		t.Fatalf("DNS for laptop: %+v (only the server it can reach)", m.DNS)
	}
	r, _ := s.NetMapFor("site")
	var lp *netmap.Node
	for i := range r.Peers {
		if r.Peers[i].Name == "laptop" {
			lp = &r.Peers[i]
		}
	}
	if lp == nil || !lp.NoDevice || len(lp.Reach) != 1 || lp.Reach[0].String() != "10.42.0.0/25" || len(r.Self.Routes) != 1 {
		t.Fatalf("site's view of laptop: %+v, self routes %v", lp, r.Self.Routes)
	}
	if err := s.SetDNS("corp.example.com", nil); err != nil || len(s.DNS) != 1 {
		t.Fatalf("remove: %v %+v", err, s.DNS)
	}
}
