// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// LocalAdmin is the built-in administrator account of the admin listener
// (pqmesh-control serve --admin-listen). It is off unless a password is set
// (PQMESH_ADMIN_PASSWORD or PQMESH_ADMIN_PASSWORD_FILE). With it on, the
// admin listener asks for the username and password before anything else,
// and it may then listen on a non-loopback address, for example behind a
// Kubernetes Ingress. Without it the listener stays loopback-only and open to
// anyone with a shell on the control host, as before.
//
// The password is held in memory only and compared in constant time; it is
// never written to the state directory or passed to a child process.
type LocalAdmin struct {
	User string
	pass []byte
	tool ossl.Tool

	limit *join.Limiter
	mu    sync.Mutex
	sess  map[string]time.Time
	now   func() time.Time
}

// MinAdminPassword is the shortest password accepted for the local admin.
const MinAdminPassword = 12

// localCookie is the local admin's session cookie (separate from SSO's).
const localCookie = "pqmesh_local"

// localSession is how long a local admin sign-in lasts.
const localSession = 8 * time.Hour

// NewLocalAdmin makes the local admin account. user defaults to "admin".
func NewLocalAdmin(user, password string, tool ossl.Tool) (*LocalAdmin, error) {
	if user == "" {
		user = "admin"
	}
	if strings.ContainsAny(user, " \t\r\n:") || len(user) > 64 {
		return nil, fmt.Errorf("admin user %q: use up to 64 characters without spaces or colons", user)
	}
	password = strings.TrimRight(password, "\r\n") // from a file or a Secret
	if len(password) < MinAdminPassword {
		return nil, fmt.Errorf("admin password: use at least %d characters", MinAdminPassword)
	}
	return &LocalAdmin{User: user, pass: []byte(password), tool: tool, limit: join.NewLimiter(),
		sess: map[string]time.Time{}, now: time.Now}, nil
}

// check reports whether user and password are the local admin's.
func (a *LocalAdmin) check(user, password string) bool {
	u := subtle.ConstantTimeCompare([]byte(user), []byte(a.User))
	p := subtle.ConstantTimeCompare([]byte(password), a.pass)
	return u&p == 1
}

func (a *LocalAdmin) newSession() (*http.Cookie, error) {
	b, err := a.tool.Random(32)
	if err != nil {
		return nil, err
	}
	id := hex.EncodeToString(b)
	exp := a.now().Add(localSession)
	a.mu.Lock()
	for k, t := range a.sess {
		if a.now().After(t) {
			delete(a.sess, k)
		}
	}
	a.sess[id] = exp
	a.mu.Unlock()
	return &http.Cookie{Name: localCookie, Value: id, Path: "/admin", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Expires: exp}, nil
}

// signedIn reports whether the request carries a live local admin session.
func (a *LocalAdmin) signedIn(r *http.Request) bool {
	c, err := r.Cookie(localCookie)
	if err != nil || len(c.Value) != 64 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sess[c.Value]
	return ok && !a.now().After(exp)
}

func (a *LocalAdmin) logout(r *http.Request) {
	if c, err := r.Cookie(localCookie); err == nil {
		a.mu.Lock()
		delete(a.sess, c.Value)
		a.mu.Unlock()
	}
}

// errLocalSignIn means the admin listener wants the local admin's password.
var errLocalSignIn = errors.New("sign in with the admin password")

// localLoginPath is the local admin's sign-in page.
const localLoginPath = "/admin/login"

// secureCookie marks the cookie Secure when the browser reached us over
// HTTPS (directly, or through a TLS-terminating proxy or Ingress).
func secureCookie(c *http.Cookie, r *http.Request) *http.Cookie {
	c.Secure = r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	return c
}

// localAdminRoutes serves the sign-in page and sign-out of the local admin.
func (s *Server) localAdminRoutes(mux *http.ServeMux) {
	a := s.LocalAdmin
	page := func(w http.ResponseWriter, code int, msg string) {
		secureHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		note := ""
		if msg != "" {
			note = `<p class="err">` + html.EscapeString(msg) + `</p>`
		}
		fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>pqmesh admin sign-in</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{font:15px system-ui,sans-serif;background:#f6f7f9;display:flex;justify-content:center;padding-top:12vh}
form{background:#fff;padding:28px;border-radius:10px;box-shadow:0 1px 4px #0002;width:300px}
h1{font-size:18px;margin:0 0 16px}label{display:block;margin:10px 0 4px}
input{width:100%%;box-sizing:border-box;padding:8px;font:inherit}
button{margin-top:16px;width:100%%;padding:9px;font:inherit;background:#1f4fd1;color:#fff;border:0;border-radius:6px}
.err{color:#b00020}</style></head><body><form method="post" action="%s">
<h1>pqmesh admin</h1>%s<label for="u">Username</label><input id="u" name="user" autocomplete="username" value="%s" required>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Sign in</button></form></body></html>`, localLoginPath, note, html.EscapeString(a.User))
	}
	mux.HandleFunc("GET "+localLoginPath, func(w http.ResponseWriter, r *http.Request) {
		if a.signedIn(r) {
			http.Redirect(w, r, "/admin/", http.StatusFound)
			return
		}
		page(w, http.StatusOK, "")
	})
	mux.HandleFunc("POST "+localLoginPath, func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if !a.limit.Allow(host) {
			page(w, http.StatusTooManyRequests, "Too many attempts; wait a minute and try again.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if err := r.ParseForm(); err != nil {
			page(w, http.StatusBadRequest, "Bad request.")
			return
		}
		if !a.check(r.PostForm.Get("user"), r.PostForm.Get("password")) {
			s.audit("local:"+r.PostForm.Get("user"), "admin-login-failed", map[string]any{"from": host})
			page(w, http.StatusUnauthorized, "Wrong username or password.")
			return
		}
		c, err := a.newSession()
		if err != nil {
			page(w, http.StatusInternalServerError, "Could not start a session: "+err.Error())
			return
		}
		s.audit("local:"+a.User, "admin-login", map[string]any{"from": host})
		http.SetCookie(w, secureCookie(c, r))
		http.Redirect(w, r, "/admin/", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /admin/logout", func(w http.ResponseWriter, r *http.Request) {
		a.logout(r)
		http.SetCookie(w, secureCookie(&http.Cookie{Name: localCookie, Value: "", Path: "/admin", MaxAge: -1,
			HttpOnly: true, SameSite: http.SameSiteStrictMode}, r))
		http.Redirect(w, r, localLoginPath, http.StatusSeeOther)
	})
}

// audit records an event, ignoring errors opening the state (the request
// already succeeded or failed on its own merits).
func (s *Server) audit(actor, action string, detail map[string]any) {
	if st, err := s.state(); err == nil {
		st.Audit(actor, action, detail)
	}
}
