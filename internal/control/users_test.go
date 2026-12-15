// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/bstinchcomb1/pqmesh/internal/sso"
)

func mesh(t *testing.T) *State {
	t.Helper()
	s, tl := initState(t)
	for _, d := range []struct{ name, tag string }{{"alice-laptop", ""}, {"bob-laptop", ""}, {"og-1", "tag:opengear"}, {"srv-1", "tag:server"}} {
		var tags []string
		if d.tag != "" {
			tags = []string{d.tag}
		}
		if _, err := s.Sign(csr(t, tl, d.name), d.name, nil, tags, 0); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func reach(s *State, a string) string {
	m, _ := s.NetMapFor(a)
	return peerNames(m)
}

// Default deny: devices (and users) are isolated; only the control node is
// reachable until a rule allows a pair.
func TestDefaultIsolation(t *testing.T) {
	s := mesh(t)
	for _, d := range []string{"alice-laptop", "og-1", "srv-1"} {
		if got := reach(s, d); got != "control" {
			t.Fatalf("%s reaches %q with no rules; want only control", d, got)
		}
	}
	if got := reach(s, "control"); got != "alice-laptop,bob-laptop,og-1,srv-1" {
		t.Fatalf("control must reach everyone: %s", got)
	}
	if err := s.AddACL(ACL{Src: []string{"*"}, Dst: []string{"*"}}); err != nil {
		t.Fatal(err)
	}
	if got := reach(s, "og-1"); got != "alice-laptop,bob-laptop,control,srv-1" {
		t.Fatalf("* <-> * is a full mesh: %s", got)
	}
	if err := s.ClearACLs(); err != nil {
		t.Fatal(err)
	}
	if got := reach(s, "og-1"); got != "control" {
		t.Fatalf("clearing rules isolates again: %s", got)
	}
}

func TestUserAndGroupSelectors(t *testing.T) {
	s := mesh(t)
	if err := s.SaveUser("alice", "alice@example.com", []string{"group:netops"}); err == nil {
		t.Fatal("user saved into a group that does not exist")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.AddGroup("group:netops", "network operations"))
	must(s.SaveUser("alice", "alice@example.com", []string{"group:netops"}))
	must(s.SaveUser("bob", "", nil))
	must(s.SetDevice("alice-laptop", "alice", nil))
	must(s.SetDevice("bob-laptop", "bob", nil))
	if err := s.SetDevice("og-1", "mallory", []string{"tag:opengear"}); err == nil {
		t.Fatal("owner that does not exist accepted")
	}
	must(s.AddACL(ACL{Name: "netops to consoles", Src: []string{"group:netops"}, Dst: []string{"tag:opengear"}}))
	must(s.AddACL(ACL{Src: []string{"user:bob"}, Dst: []string{"srv-1"}}))
	if got := reach(s, "og-1"); got != "alice-laptop,control" {
		t.Fatalf("og-1 reaches %s, want alice-laptop (group:netops) and control", got)
	}
	if got := reach(s, "bob-laptop"); got != "control,srv-1" {
		t.Fatalf("bob-laptop reaches %s", got)
	}
	if got := reach(s, "alice-laptop"); strings.Contains(got, "bob-laptop") {
		t.Fatalf("users are not isolated from each other: %s", got)
	}
	// moving a device between groups changes access at once
	must(s.SetDevice("og-1", "", nil))
	if got := reach(s, "og-1"); got != "control" {
		t.Fatalf("og-1 left tag:opengear but still reaches %s", got)
	}
	if err := s.RemoveGroup("group:netops"); err == nil {
		t.Fatal("removed a group that a rule still uses")
	}
	must(s.RemoveACL(0))
	must(s.RemoveGroup("group:netops"))
	if len(s.Users["alice"].Groups) != 0 {
		t.Fatal("membership survived group removal")
	}
	must(s.RemoveUser("bob"))
	if s.Owners["bob-laptop"] != "" {
		t.Fatal("device still owned by a removed user")
	}
	for _, bad := range []string{"user:", "group:Bad", "tag:x y", "user:a;b"} {
		if err := s.AddACL(ACL{Src: []string{bad}, Dst: []string{"*"}}); err == nil {
			t.Fatalf("bad selector %q accepted", bad)
		}
	}
}

// The admin API answers only devices owned by group:admins members (inside
// the mesh) or local users (loopback listener), needs the CSRF header for
// changes, audits every change, and can be switched off.
func TestAdminAPI(t *testing.T) {
	s := mesh(t)
	if err := s.SaveUser("alice", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDevice("alice-laptop", "alice", nil); err != nil {
		t.Fatal(err)
	}
	alice := s.Nodes["alice-laptop"].OverlayIP.String() + ":5000"
	srv := &Server{Dir: s.dir, Tool: s.ssl}
	mesh, local := srv.Handler(), srv.AdminHandler()
	do := func(h http.Handler, method, path, from string, body any, csrf bool) *httptest.ResponseRecorder {
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.RemoteAddr = from
		if csrf {
			r.Header.Set("X-Pqmesh-Admin", "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do(mesh, "GET", "/admin/api/state", alice, nil, false); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin device got %d", w.Code)
	}
	// bootstrap on the control host: make alice an admin
	if w := do(local, "PUT", "/admin/api/users/alice", "127.0.0.1:4000", map[string]any{"groups": []string{AdminGroup}}, false); w.Code != http.StatusForbidden {
		t.Fatalf("change without the CSRF header got %d", w.Code)
	}
	if w := do(local, "PUT", "/admin/api/users/alice", "127.0.0.1:4000", map[string]any{"groups": []string{AdminGroup}}, true); w.Code != http.StatusOK {
		t.Fatalf("local bootstrap: %d %s", w.Code, w.Body)
	}
	w := do(mesh, "GET", "/admin/api/state", alice, nil, false)
	var v AdminView
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.You != "alice@alice-laptop" || len(v.Devices) != 5 {
		t.Fatalf("admin view: %d %s", w.Code, w.Body)
	}
	if w := do(mesh, "GET", "/admin/", alice, nil, false); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "pqmesh admin") ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("UI page: %d", w.Code)
	}
	// rules and devices through the API; the access matrix follows
	if w := do(mesh, "POST", "/admin/api/rules", alice, ACL{Src: []string{"user:alice"}, Dst: []string{"tag:opengear"}}, true); w.Code != http.StatusOK {
		t.Fatalf("add rule: %d %s", w.Code, w.Body)
	}
	_ = json.Unmarshal(do(mesh, "GET", "/admin/api/state", alice, nil, false).Body.Bytes(), &v)
	idx := map[string]int{}
	for i, d := range v.Devices {
		idx[d.Name] = i
	}
	if !v.Access[idx["alice-laptop"]][idx["og-1"]] || v.Access[idx["bob-laptop"]][idx["og-1"]] || v.Access[idx["alice-laptop"]][idx["bob-laptop"]] {
		t.Fatalf("access matrix wrong: %v", v.Access)
	}
	if w := do(mesh, "PUT", "/admin/api/devices/og-1", alice, map[string]any{"tags": []string{"tag:opengear", "tag:east"}, "owner": ""}, true); w.Code != http.StatusOK {
		t.Fatalf("set device: %d %s", w.Code, w.Body)
	}
	if w := do(mesh, "PUT", "/admin/api/devices/og-1", alice, map[string]any{"tags": []string{"bad tag"}}, true); w.Code != http.StatusBadRequest {
		t.Fatalf("bad tag accepted: %d", w.Code)
	}
	if w := do(mesh, "DELETE", "/admin/api/users/alice", alice, nil, true); w.Code != http.StatusConflict {
		t.Fatalf("admin removed themselves: %d", w.Code)
	}
	audit, err := os.ReadFile(s.dir + "/audit.log")
	if err != nil || !strings.Contains(string(audit), `"actor":"local"`) || !strings.Contains(string(audit), `{"action":"add-rule","actor":"alice@alice-laptop"`) {
		t.Fatalf("audit log: %v\n%s", err, audit)
	}
	// switched off: no UI, no admin API inside the mesh
	off := (&Server{Dir: s.dir, Tool: s.ssl, NoAdmin: true}).Handler()
	if w := do(off, "GET", "/admin/api/state", alice, nil, false); w.Code != http.StatusNotFound {
		t.Fatalf("admin API with the web UI disabled: %d", w.Code)
	}
}

// With SSO on, the web UI inside the mesh needs a signed-in member of
// group:admins; the IdP's groups are mapped and kept in sync.
func TestSSOAdmin(t *testing.T) {
	s := mesh(t)
	cfg := sso.Config{Mode: "oidc", PublicURL: "http://100.96.0.1:8080", GroupPrefix: "pqmesh-", SyncGroups: true,
		GroupMap: map[string]string{"cn=netops": "group:netops"},
		OIDC:     &sso.OIDC{Issuer: "https://idp.example.org", ClientID: "pqmesh"}}
	if err := sso.Save(s.dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveUser("bob", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDevice("bob-laptop", "bob", nil); err != nil {
		t.Fatal(err)
	}
	bob := s.Nodes["bob-laptop"].OverlayIP.String() + ":5000"
	srv := &Server{Dir: s.dir, Tool: s.ssl}
	h := srv.Handler()
	get := func(path string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = bob
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := get("/admin/api/state", nil); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), sso.PathLogin) {
		t.Fatalf("no session: %d %s", w.Code, w.Body)
	}
	if w := get("/admin/", nil); w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), sso.PathLogin+"?return=") {
		t.Fatalf("UI without session: %d %v", w.Code, w.Header())
	}
	// carol signs in with an IdP group that maps to group:admins
	admin, err := s.SSOLogin(sso.Identity{User: "carol", Email: "carol@example.org", Groups: []string{"pqmesh-admins", "cn=netops", "other"}}, cfg)
	if err != nil || !admin {
		t.Fatalf("SSO login: %v %v", admin, err)
	}
	s, _ = Open(s.dir, s.ssl)
	if u := s.Users["carol"]; u == nil || strings.Join(u.Groups, ",") != "group:admins,group:netops" || s.Groups["group:netops"].Description != SSOGroupDescription {
		t.Fatalf("provisioned %+v groups %v", s.Users["carol"], s.Groups)
	}
	p, err := srv.provider()
	if err != nil || p == nil {
		t.Fatal("provider", err)
	}
	c, _ := p.NewSession("carol")
	w := get("/admin/api/state", c)
	var v AdminView
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.You != "sso:carol" || !v.SSO {
		t.Fatalf("signed-in admin: %d %s", w.Code, w.Body)
	}
	// an admin added by hand keeps group:staff when the IdP stops asserting
	// group:admins; the IdP-granted groups go
	if err := s.AddGroup("group:staff", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeUserGroups("carol", []string{"group:staff"}, nil); err != nil {
		t.Fatal(err)
	}
	if admin, _ := s.SSOLogin(sso.Identity{User: "carol", Groups: []string{"other"}}, cfg); admin {
		t.Fatal("still admin after the IdP dropped the group")
	}
	s, _ = Open(s.dir, s.ssl)
	if g := strings.Join(s.Users["carol"].Groups, ","); g != "group:staff" {
		t.Fatalf("after sync: %s", g)
	}
	if w := get("/admin/api/state", c); w.Code != http.StatusForbidden {
		t.Fatalf("signed in but no longer admin: %d", w.Code)
	}
	// the local listener needs no sign-in
	r := httptest.NewRequest("GET", "/admin/api/state", nil)
	r.RemoteAddr = "127.0.0.1:4000"
	lw := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(lw, r)
	if lw.Code != http.StatusOK {
		t.Fatalf("local listener with SSO on: %d", lw.Code)
	}
	if w := get(sso.PathMetadata, nil); w.Code != http.StatusNotFound {
		t.Fatalf("SAML metadata in OIDC mode: %d", w.Code)
	}
	if _, err := s.SSOLogin(sso.Identity{User: "Bad User!"}, cfg); err == nil {
		t.Fatal("invalid user name provisioned")
	}
}

// Programmatic group membership and import/export over the admin API.
func TestAdminMembershipAPI(t *testing.T) {
	s := mesh(t)
	srv := &Server{Dir: s.dir, Tool: s.ssl}
	h := srv.AdminHandler()
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:4000"
		r.Header.Set("X-Pqmesh-Admin", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	dir := Directory{Groups: []Group{{Name: "group:netops", Description: "network operations"}},
		Users: []User{{Name: "alice", Groups: []string{"group:netops"}}, {Name: "bob"}},
		Rules: []ACL{{Name: "netops to consoles", Src: []string{"group:netops"}, Dst: []string{"tag:opengear"}}}}
	if w := do("POST", "/admin/api/import", dir); w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/admin/api/groups/group:netops/members", map[string][]string{"add": {"bob"}, "remove": {"alice"}}); w.Code != http.StatusOK {
		t.Fatalf("members: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/admin/api/groups/group:netops/members", map[string][]string{"add": {"nobody"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown member accepted: %d", w.Code)
	}
	var got Directory
	w := do("GET", "/admin/api/export", nil)
	if json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("export: %s", w.Body)
	}
	members := map[string]string{}
	for _, u := range got.Users {
		members[u.Name] = strings.Join(u.Groups, ",")
	}
	if members["alice"] != "" || members["bob"] != "group:netops" || len(got.Rules) != 1 {
		t.Fatalf("export after change: %+v", got)
	}
	var audit []map[string]any
	if w := do("GET", "/admin/api/audit?tail=2", nil); json.Unmarshal(w.Body.Bytes(), &audit) != nil || len(audit) != 2 || audit[1]["action"] != "change-members" {
		t.Fatalf("audit: %s", w.Body)
	}
}

// Port-specific rules: one-way, per service; a rule without ports wins.
func TestPortRules(t *testing.T) {
	s := mesh(t)
	if err := s.AddACL(ACL{Src: []string{"tag:opengear"}, Dst: []string{"srv-1"}, Ports: []string{"tcp/22", "bogus"}}); err == nil {
		t.Fatal("bad port accepted")
	}
	if err := s.AddACL(ACL{Src: []string{"alice-laptop"}, Dst: []string{"tag:opengear"}, Ports: []string{"tcp/443", "TCP/22", "icmp"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddACL(ACL{Src: []string{"og-1"}, Dst: []string{"srv-1"}, Ports: []string{"udp/514"}}); err != nil {
		t.Fatal(err)
	}
	ok, p := s.Access(s.Nodes["alice-laptop"], s.Nodes["og-1"])
	if !ok || p == nil || strings.Join(p.To, ",") != "icmp,tcp/22,tcp/443" || len(p.From) != 0 {
		t.Fatalf("alice -> og-1: %v %+v", ok, p)
	}
	ok, p = s.Access(s.Nodes["og-1"], s.Nodes["alice-laptop"])
	if !ok || p == nil || len(p.To) != 0 || strings.Join(p.From, ",") != "icmp,tcp/22,tcp/443" {
		t.Fatalf("og-1 sees alice: %v %+v", ok, p)
	}
	m, _ := s.NetMapFor("og-1")
	for _, peer := range m.Peers {
		switch peer.Name {
		case "control":
			if peer.Ports != nil {
				t.Fatal("control must be unrestricted")
			}
		case "srv-1":
			if peer.Ports == nil || strings.Join(peer.Ports.To, ",") != "udp/514" {
				t.Fatalf("og-1 -> srv-1: %+v", peer.Ports)
			}
		}
	}
	if ok, _ := s.Access(s.Nodes["bob-laptop"], s.Nodes["og-1"]); ok {
		t.Fatal("bob has no rule")
	}
	// a rule without ports between the pair overrides the service rules
	if err := s.AddACL(ACL{Src: []string{"og-1"}, Dst: []string{"alice-laptop"}}); err != nil {
		t.Fatal(err)
	}
	if ok, p := s.Access(s.Nodes["alice-laptop"], s.Nodes["og-1"]); !ok || p != nil {
		t.Fatalf("full rule: %v %+v", ok, p)
	}
}
