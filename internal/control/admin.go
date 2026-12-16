// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/sso"
)

// The admin UI and its JSON API.
//
// Who may use it:
//   - on the control node's overlay address (inside the mesh): requests from
//     a device owned by a member of group:admins. The source address is the
//     device's tunnel identity (ML-DSA-87 certificate), as for /v1/netmap, so
//     there are no passwords or sessions to steal.
//   - on the local admin listener (127.0.0.1 by default, see
//     pqmesh-control serve --admin-listen): anyone with a shell on the control
//     host, for bootstrapping the first admin.
//
// Changes need the X-Pqmesh-Admin header: browsers cannot add it to a
// cross-site request without a CORS preflight, which this server never
// grants, so another web page cannot drive the API (CSRF).

//go:embed ui/index.html
var adminPage []byte

type adminCtx struct {
	st    *State
	actor string
}

// errSignIn means the request needs an SSO sign-in first.
var errSignIn = errors.New("sign in first")

// adminActor authorises a request and names who made it. Locally (loopback
// listener) everyone is an administrator. Inside the mesh: with SSO on, a
// signed-in member of group:admins; without SSO, a device owned by one.
func (s *Server) adminActor(st *State, r *http.Request, local bool) (string, error) {
	if local {
		if s.LocalAdmin == nil {
			return "local", nil
		}
		if !s.LocalAdmin.signedIn(r) {
			return "", errLocalSignIn
		}
		return "local:" + s.LocalAdmin.User, nil
	}
	p, err := s.provider()
	if err != nil {
		return "", err
	}
	if p != nil {
		sess, ok := p.Session(r)
		if !ok {
			return "", errSignIn
		}
		if u := st.Users[sess.User]; u == nil || !inGroup(u, AdminGroup) {
			return "", fmt.Errorf("%s is signed in but not in %s", sess.User, AdminGroup)
		}
		return "sso:" + sess.User, nil
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "", errors.New("bad remote address")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", errors.New("bad remote address")
	}
	n, ok := st.NodeByOverlayIP(ip)
	if !ok || !st.IsAdmin(n.Name) {
		return "", errors.New("admin access needs a device owned by a member of " + AdminGroup)
	}
	return st.Owners[n.Name] + "@" + n.Name, nil
}

// actorUser is the pqmesh user behind an admin actor ("" for local).
func actorUser(actor string) string {
	if u, ok := strings.CutPrefix(actor, "sso:"); ok {
		return u
	}
	if i := strings.LastIndex(actor, "@"); i > 0 {
		return actor[:i]
	}
	return ""
}

func inGroup(u *User, g string) bool {
	for _, x := range u.Groups {
		if x == g {
			return true
		}
	}
	return false
}

func (s *Server) admin(local bool, h func(http.ResponseWriter, *http.Request, adminCtx) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w)
		st, err := s.state()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		actor, err := s.adminActor(st, r, local)
		if errors.Is(err, errLocalSignIn) {
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/admin/api/") {
				http.Redirect(w, r, localLoginPath, http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "sign in", "login": localLoginPath})
			return
		}
		if errors.Is(err, errSignIn) {
			login := sso.PathLogin + "?return=" + url.QueryEscape(r.URL.RequestURI())
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/admin/api/") {
				http.Redirect(w, r, login, http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "sign in", "login": sso.PathLogin + "?return=/admin/"})
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			if r.Header.Get("X-Pqmesh-Admin") != "1" {
				http.Error(w, "missing X-Pqmesh-Admin header", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		if err := h(w, r, adminCtx{st: st, actor: actor}); err != nil {
			code := http.StatusBadRequest
			var he httpErr
			if errors.As(err, &he) {
				code = he.code
			}
			http.Error(w, err.Error(), code)
		}
	}
}

func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
}

// ssoRoutes are the sign-in endpoints (inside the mesh only). They are not
// behind the admin check: the IdP's POST is cross-site by nature, and each
// response is bound to a login this server started.
func (s *Server) ssoRoutes(mux *http.ServeMux) {
	page := func(w http.ResponseWriter, code int, title, msg string) {
		secureHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		fmt.Fprintf(w, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>pqmesh admin</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem}a{color:#2556c4}</style></head>
<body><h1 style="font-size:18px">%s</h1><p>%s</p><p><a href="%s">Sign in again</a></p></body></html>`,
			html.EscapeString(title), html.EscapeString(msg), sso.PathLogin)
	}
	mux.HandleFunc("GET "+sso.PathLogin, func(w http.ResponseWriter, r *http.Request) {
		p, err := s.provider()
		if err != nil || p == nil {
			page(w, http.StatusNotFound, "Single sign-on is not configured", "Use pqmesh-control sso to set it up.")
			return
		}
		u, err := p.LoginURL(r.URL.Query().Get("return"))
		if err != nil {
			page(w, http.StatusBadGateway, "Cannot reach the identity provider", err.Error())
			return
		}
		http.Redirect(w, r, u, http.StatusFound)
	})
	finish := func(w http.ResponseWriter, r *http.Request) {
		p, err := s.provider()
		if err != nil || p == nil {
			page(w, http.StatusNotFound, "Single sign-on is not configured", "")
			return
		}
		st, err := s.state()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		id, ret, err := p.Callback(r)
		if err != nil {
			st.Audit("sso", "sso-login-failed", map[string]string{"error": err.Error(), "from": r.RemoteAddr})
			page(w, http.StatusForbidden, "Sign-in failed", err.Error())
			return
		}
		admin, err := st.SSOLogin(id, p.Config)
		if err != nil {
			st.Audit("sso", "sso-login-failed", map[string]string{"user": id.User, "error": err.Error()})
			page(w, http.StatusForbidden, "Sign-in failed", err.Error())
			return
		}
		st.Audit("sso:"+id.User, "sso-login", map[string]any{"via": id.Via, "idp_groups": id.Groups, "admin": admin})
		if !admin {
			page(w, http.StatusForbidden, "Signed in, but not an administrator",
				id.User+" is not in "+AdminGroup+". Ask an administrator, or map your IdP group to "+AdminGroup+".")
			return
		}
		c, err := p.NewSession(id.User)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, c)
		http.Redirect(w, r, ret, http.StatusSeeOther)
	}
	mux.HandleFunc("GET "+sso.PathCallback, finish)
	mux.HandleFunc("POST "+sso.PathACS, finish)
	mux.HandleFunc("GET "+sso.PathMetadata, func(w http.ResponseWriter, r *http.Request) {
		p, err := s.provider()
		if err != nil || p == nil || p.Mode != "saml" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = w.Write(p.SPMetadata())
	})
	mux.HandleFunc("POST "+sso.PathLogout, func(w http.ResponseWriter, r *http.Request) {
		if p, _ := s.provider(); p != nil {
			if sess, ok := p.Session(r); ok {
				if st, err := s.state(); err == nil {
					st.Audit("sso:"+sess.User, "sso-logout", nil)
				}
			}
			http.SetCookie(w, p.Logout(r))
		}
		http.Redirect(w, r, "/admin/", http.StatusSeeOther)
	})
}

type httpErr struct {
	code int
	msg  string
}

func (e httpErr) Error() string { return e.msg }

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(v)
}

// AdminView is what the UI shows.
type AdminView struct {
	Org     string   `json:"org"`
	You     string   `json:"you"`
	SSO     bool     `json:"sso"`
	Version int      `json:"version"`
	Users   []User   `json:"users"`
	Groups  []Group  `json:"groups"`  // user groups (group:...)
	DevGrps []Group  `json:"devgrps"` // device groups (tag:...)
	Devices []Device `json:"devices"`
	Rules   []ACL    `json:"rules"`
	Access  [][]bool `json:"access"` // Access[i][j]: Devices[i] may reach Devices[j]
}

// Device is a node as the admin UI shows it.
type Device struct {
	Name      string   `json:"name"`
	Overlay   string   `json:"overlay"`
	Owner     string   `json:"owner,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
	Control   bool     `json:"control,omitempty"`
}

func (st *State) view(you string) AdminView {
	v := AdminView{Org: st.Org, You: you, Version: st.Version, Rules: append([]ACL{}, st.ACLs...)}
	v.SSO = strings.HasPrefix(you, "sso:")
	names := make([]string, 0, len(st.Users))
	for n := range st.Users {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v.Users = append(v.Users, *st.Users[n])
	}
	seen := map[string]bool{AdminGroup: true}
	v.Groups = append(v.Groups, Group{Name: AdminGroup, Description: "may use this admin UI from their own devices"})
	if g := st.Groups[AdminGroup]; g != nil && g.Description != "" {
		v.Groups[0].Description = g.Description
	}
	gnames := make([]string, 0, len(st.Groups))
	for n := range st.Groups {
		gnames = append(gnames, n)
	}
	for _, n := range st.Nodes {
		gnames = append(gnames, n.Tags...)
	}
	sort.Strings(gnames)
	for _, n := range gnames {
		if seen[n] {
			continue
		}
		seen[n] = true
		g := Group{Name: n}
		if st.Groups[n] != nil {
			g = *st.Groups[n]
		}
		if strings.HasPrefix(n, "tag:") {
			v.DevGrps = append(v.DevGrps, g)
		} else {
			v.Groups = append(v.Groups, g)
		}
	}
	for _, n := range st.SortedNames() {
		x := st.Nodes[n]
		v.Devices = append(v.Devices, Device{Name: n, Overlay: x.OverlayIP.String(), Owner: st.Owners[n],
			Tags: x.Tags, Endpoints: x.Endpoints, Control: n == st.Control})
	}
	v.Access = make([][]bool, len(v.Devices))
	for i, a := range v.Devices {
		v.Access[i] = make([]bool, len(v.Devices))
		for j, b := range v.Devices {
			v.Access[i][j] = i != j && st.Allowed(st.Nodes[a.Name], st.Nodes[b.Name])
		}
	}
	return v
}

// adminRoutes registers the UI and API; local marks the localhost listener.
func (s *Server) adminRoutes(mux *http.ServeMux, local bool) {
	ok := func(c adminCtx, w http.ResponseWriter, action string, detail any) error {
		c.st.Audit(c.actor, action, detail)
		st, err := s.state()
		if err != nil {
			return err
		}
		return writeJSON(w, st.view(c.actor))
	}
	mux.HandleFunc("GET /admin/{$}", s.admin(local, func(w http.ResponseWriter, _ *http.Request, _ adminCtx) error {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, err := w.Write(adminPage)
		return err
	}))
	mux.HandleFunc("GET /admin/api/state", s.admin(local, func(w http.ResponseWriter, _ *http.Request, c adminCtx) error {
		return writeJSON(w, c.st.view(c.actor))
	}))
	mux.HandleFunc("PUT /admin/api/users/{name}", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		var req struct {
			Email  string   `json:"email"`
			Groups []string `json:"groups"`
		}
		if err := decode(r, &req); err != nil {
			return err
		}
		name := r.PathValue("name")
		if err := c.st.SaveUser(name, req.Email, req.Groups); err != nil {
			return err
		}
		return ok(c, w, "save-user", map[string]any{"user": name, "email": req.Email, "groups": req.Groups})
	}))
	mux.HandleFunc("DELETE /admin/api/users/{name}", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		name := r.PathValue("name")
		if actorUser(c.actor) == name {
			return httpErr{http.StatusConflict, "you cannot remove yourself"}
		}
		if err := c.st.RemoveUser(name); err != nil {
			return err
		}
		return ok(c, w, "remove-user", map[string]any{"user": name})
	}))
	mux.HandleFunc("PUT /admin/api/groups/{name}", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		var req struct {
			Description string `json:"description"`
		}
		if err := decode(r, &req); err != nil {
			return err
		}
		name := r.PathValue("name")
		if err := c.st.AddGroup(name, req.Description); err != nil {
			return err
		}
		return ok(c, w, "save-group", map[string]any{"group": name, "description": req.Description})
	}))
	mux.HandleFunc("DELETE /admin/api/groups/{name}", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		name := r.PathValue("name")
		if err := c.st.RemoveGroup(name); err != nil {
			return err
		}
		return ok(c, w, "remove-group", map[string]any{"group": name})
	}))
	mux.HandleFunc("POST /admin/api/groups/{name}/members", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		var req struct {
			Add    []string `json:"add"`
			Remove []string `json:"remove"`
		}
		if err := decode(r, &req); err != nil {
			return err
		}
		name := r.PathValue("name")
		if err := c.st.ChangeMembers(name, req.Add, req.Remove); err != nil {
			return err
		}
		return ok(c, w, "change-members", map[string]any{"group": name, "add": req.Add, "remove": req.Remove})
	}))
	mux.HandleFunc("GET /admin/api/export", s.admin(local, func(w http.ResponseWriter, _ *http.Request, c adminCtx) error {
		return writeJSON(w, c.st.Export())
	}))
	mux.HandleFunc("POST /admin/api/import", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		var d Directory
		if err := decode(r, &d); err != nil {
			return err
		}
		q := r.URL.Query()
		opts := ImportOptions{ReplaceRules: q.Get("replace_rules") == "1", PruneUsers: q.Get("prune_users") == "1", PruneGroups: q.Get("prune_groups") == "1"}
		sum, err := c.st.Import(d, opts)
		if err != nil {
			return err
		}
		c.st.Audit(c.actor, "import", map[string]any{"summary": sum, "options": opts})
		return writeJSON(w, map[string]string{"imported": sum})
	}))
	mux.HandleFunc("GET /admin/api/audit", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		n, _ := strconv.Atoi(r.URL.Query().Get("tail"))
		if n <= 0 || n > 10000 {
			n = 200
		}
		return writeJSON(w, c.st.AuditTail(n))
	}))
	mux.HandleFunc("PUT /admin/api/devices/{name}", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		var req struct {
			Owner string   `json:"owner"`
			Tags  []string `json:"tags"`
		}
		if err := decode(r, &req); err != nil {
			return err
		}
		name := r.PathValue("name")
		if err := c.st.SetDevice(name, req.Owner, req.Tags); err != nil {
			return err
		}
		return ok(c, w, "set-device", map[string]any{"device": name, "owner": req.Owner, "tags": req.Tags})
	}))
	mux.HandleFunc("POST /admin/api/rules", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		var req ACL
		if err := decode(r, &req); err != nil {
			return err
		}
		if len(req.Name) > 80 {
			return errors.New("rule name too long")
		}
		if err := c.st.AddACL(req); err != nil {
			return err
		}
		return ok(c, w, "add-rule", req)
	}))
	mux.HandleFunc("DELETE /admin/api/rules/{index}", s.admin(local, func(w http.ResponseWriter, r *http.Request, c adminCtx) error {
		i, err := strconv.Atoi(r.PathValue("index"))
		if err != nil {
			return err
		}
		if err := c.st.RemoveACL(i); err != nil {
			return err
		}
		return ok(c, w, "remove-rule", map[string]any{"index": i})
	}))
}

// AdminHandler serves only the admin UI/API, for the local listener.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	s.adminRoutes(mux, true)
	if s.LocalAdmin != nil {
		s.localAdminRoutes(mux)
	}
	mux.Handle("GET /{$}", http.RedirectHandler("/admin/", http.StatusFound))
	return mux
}
